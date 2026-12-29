/**
 * Offline deterministic V5-J scorecard for fully judged ranked queues.
 * No model fitting, I/O, network access, or mutation is performed.
 * Duplicate case IDs consume ranking slots but count at most once as retrieved.
 */

export const RANKING_CUTOFF = 10;

function validateQueue(queue) {
  if (!queue || typeof queue.queueId !== 'string' || queue.queueId.length === 0) {
    throw new TypeError('Each queue requires a non-empty queueId');
  }
  if (!Array.isArray(queue.ranked) || !Array.isArray(queue.cases)) {
    throw new TypeError(`Queue "${queue.queueId}" requires ranked and cases arrays`);
  }
  const labels = new Map();
  for (const row of queue.cases) {
    if (!row || typeof row.caseId !== 'string' || row.caseId.length === 0) {
      throw new TypeError(`Queue "${queue.queueId}" has an invalid caseId`);
    }
    if (!['confirmed', 'not-confirmed', 'uncertain'].includes(row.outcome)) {
      throw new TypeError(`Queue "${queue.queueId}" has invalid outcome for "${row.caseId}"`);
    }
    if (labels.has(row.caseId)) throw new Error(`Queue "${queue.queueId}" has duplicate judged case "${row.caseId}"`);
    labels.set(row.caseId, row.outcome);
  }
  const ranked = queue.ranked.map((row) => {
    const caseId = typeof row === 'string' ? row : row?.caseId;
    if (typeof caseId !== 'string' || caseId.length === 0) throw new TypeError(`Queue "${queue.queueId}" has invalid ranked case`);
    if (!labels.has(caseId)) throw new Error(`Queue "${queue.queueId}" contains unjudged ranked case "${caseId}"`);
    return caseId;
  });
  return { queueId: queue.queueId, ranked, labels };
}

function scoreQueue(input) {
  const queue = validateQueue(input);
  const judgedCases = [...queue.labels.values()];
  const positives = new Set([...queue.labels].filter(([, label]) => label === 'confirmed').map(([id]) => id));
  const top = queue.ranked.slice(0, RANKING_CUTOFF);
  const retrieved = new Set(top.filter((id) => positives.has(id)));
  const fullQueue = queue.ranked.length >= RANKING_CUTOFF;
  const denominator = fullQueue ? RANKING_CUTOFF : queue.ranked.length;
  const zeroPositive = positives.size === 0;
  return {
    queueId: queue.queueId,
    rankedCount: queue.ranked.length,
    judgedCount: judgedCases.length,
    positiveCases: positives.size,
    retrievedPositiveCases: retrieved.size,
    precisionAt10: denominator === 0 ? null : retrieved.size / denominator,
    precisionDenominator: denominator,
    precisionGroup: fullQueue ? 'full' : 'short',
    recallAt10: zeroPositive ? null : retrieved.size / positives.size,
    recallGroup: zeroPositive ? 'zero-positive' : 'positive',
    falseNegativesAt10: positives.size - retrieved.size,
  };
}

function mean(rows, key) {
  const values = rows.map((row) => row[key]).filter((value) => value !== null);
  return values.length ? values.reduce((sum, value) => sum + value, 0) / values.length : null;
}

export function evaluateRankedQueues(queues) {
  if (!Array.isArray(queues)) throw new TypeError('queues must be an array');
  const ids = new Set();
  const perQueue = queues.map((queue) => {
    const score = scoreQueue(queue);
    if (ids.has(score.queueId)) throw new Error(`Duplicate queueId "${score.queueId}"`);
    ids.add(score.queueId);
    return score;
  });
  const full = perQueue.filter((row) => row.precisionGroup === 'full');
  const short = perQueue.filter((row) => row.precisionGroup === 'short');
  const positive = perQueue.filter((row) => row.recallGroup === 'positive');
  const zeroPositive = perQueue.filter((row) => row.recallGroup === 'zero-positive');
  return {
    cutoff: RANKING_CUTOFF,
    queueCount: perQueue.length,
    macroPrecisionAt10: mean(perQueue, 'precisionAt10'),
    macroRecallAt10: mean(positive, 'recallAt10'),
    fullQueues: { count: full.length, macroPrecisionAt10: mean(full, 'precisionAt10') },
    shortQueues: { count: short.length, macroPrecisionAt10: mean(short, 'precisionAt10') },
    zeroPositiveQueues: { count: zeroPositive.length },
    positiveQueues: { count: positive.length, macroRecallAt10: mean(positive, 'recallAt10') },
    falseNegativesAt10: perQueue.reduce((sum, row) => sum + row.falseNegativesAt10, 0),
    perQueue,
  };
}

/** Compare a candidate with a deterministic baseline over exactly paired queues. */
export function compareRankedQueues(candidateQueues, baselineQueues) {
  const candidate = evaluateRankedQueues(candidateQueues);
  const baseline = evaluateRankedQueues(baselineQueues);
  const baseById = new Map(baseline.perQueue.map((row) => [row.queueId, row]));
  const candidateById = new Map(candidate.perQueue.map((row) => [row.queueId, row]));
  if (baseById.size !== candidateById.size || [...candidateById.keys()].some((id) => !baseById.has(id))) {
    throw new Error('Candidate and baseline must contain the same queue IDs');
  }
  for (const row of candidateQueues) {
    const paired = baselineQueues.find((other) => other.queueId === row.queueId);
    const a = new Map(row.cases.map((item) => [item.caseId, item.outcome]));
    const b = new Map(paired.cases.map((item) => [item.caseId, item.outcome]));
    if (a.size !== b.size || [...a].some(([id, outcome]) => b.get(id) !== outcome)) {
      throw new Error(`Candidate and baseline labels differ for queue "${row.queueId}"`);
    }
  }
  const pairedDeltas = candidate.perQueue.map((row) => {
    const base = baseById.get(row.queueId);
    return {
      queueId: row.queueId,
      precisionAt10Delta: row.precisionAt10 === null || base.precisionAt10 === null ? null : row.precisionAt10 - base.precisionAt10,
      recallAt10Delta: row.recallAt10 === null || base.recallAt10 === null ? null : row.recallAt10 - base.recallAt10,
      falseNegativesAt10Delta: row.falseNegativesAt10 - base.falseNegativesAt10,
    };
  });
  const precisionDeltas = pairedDeltas.map((row) => row.precisionAt10Delta).filter((value) => value !== null);
  const recallDeltas = pairedDeltas.map((row) => row.recallAt10Delta).filter((value) => value !== null);
  const avg = (values) => values.length ? values.reduce((sum, value) => sum + value, 0) / values.length : null;
  return {
    candidate,
    baseline,
    comparison: {
      pairedQueueCount: pairedDeltas.length,
      macroPrecisionAt10Delta: candidate.macroPrecisionAt10 === null || baseline.macroPrecisionAt10 === null
        ? null : candidate.macroPrecisionAt10 - baseline.macroPrecisionAt10,
      macroRecallAt10Delta: candidate.macroRecallAt10 === null || baseline.macroRecallAt10 === null
        ? null : candidate.macroRecallAt10 - baseline.macroRecallAt10,
      meanPairedPrecisionAt10Delta: avg(precisionDeltas),
      meanPairedRecallAt10Delta: avg(recallDeltas),
      falseNegativesAt10Delta: candidate.falseNegativesAt10 - baseline.falseNegativesAt10,
      pairedDeltas,
    },
  };
}

/**
 * Full V5-J multidimensional scorecard: AP, NDCG@10, selective precision/coverage,
 * P1 misses, time-to-first-confirmed, Brier calibration, and per-family stratification.
 */
export function evaluateFullScorecard(queues) {
  const base = evaluateRankedQueues(queues);
  const perFamilyAcc = new Map();
  let apSum = 0;
  let ndcgSum = 0;
  let firstPosRankSum = 0;
  let firstPosQueueCount = 0;
  let totalRankedWithPrediction = 0;
  let brierSum = 0;
  let totalScored = 0;
  let totalTop10Slots = 0;
  let priorityOneMisses = 0;

  for (const queue of queues) {
    const validated = validateQueue(queue);
    const caseById = new Map(queue.cases.map((c) => [c.caseId, c]));
    const positives = new Set(queue.cases.filter((c) => c.outcome === 'confirmed').map((c) => c.caseId));
    const top = queue.ranked.slice(0, RANKING_CUTOFF);

    // P1 misses: confirmed cases flagged priorityOne === true omitted from top-10
    const topSet = new Set(top.map((r) => (typeof r === 'string' ? r : r.caseId)));
    for (const c of queue.cases) {
      if (c.outcome === 'confirmed' && c.priorityOne === true && !topSet.has(c.caseId)) {
        priorityOneMisses++;
      }
      if (c.outcome !== 'uncertain') {
        const fam = typeof c.family === 'string' && c.family.length > 0 ? c.family : 'unknown';
        let fAcc = perFamilyAcc.get(fam);
        if (!fAcc) {
          fAcc = { labeledCount: 0, tpTop10: 0, positivesTotal: 0, brierSum: 0, probCount: 0 };
          perFamilyAcc.set(fam, fAcc);
        }
        fAcc.labeledCount++;
        if (c.outcome === 'confirmed') {
          fAcc.positivesTotal++;
          if (topSet.has(c.caseId)) fAcc.tpTop10++;
        }
      }
    }

    // Time to first useful result, AP, NDCG@10, selective coverage, Brier score
    const seen = new Set();
    let hits = 0;
    let precSum = 0;
    let dcg = 0;
    let firstHitRank = null;
    for (let idx = 0; idx < top.length; idx++) {
      const rawRow = top[idx];
      const caseId = typeof rawRow === 'string' ? rawRow : rawRow.caseId;
      const abstained = typeof rawRow === 'object' && rawRow?.abstained === true;
      totalTop10Slots++;
      if (!abstained) totalScored++;

      const meta = caseById.get(caseId);
      const isPos = positives.has(caseId) && !seen.has(caseId);
      const gain = isPos ? 2 : (meta?.outcome === 'uncertain' && !seen.has(caseId) ? 1 : 0);
      if (gain > 0) {
        dcg += gain / Math.log2(idx + 2);
      }
      seen.add(caseId);
      if (isPos) {
        hits++;
        precSum += hits / (idx + 1);
        if (firstHitRank === null) firstHitRank = idx + 1;
      }
    }
    const maxPos = Math.min(positives.size, RANKING_CUTOFF);
    let idcg = 0;
    for (let i = 0; i < maxPos; i++) idcg += 2 / Math.log2(i + 2);
    const idealLength = Math.min(RANKING_CUTOFF, maxPos + queue.cases.filter(c => c.outcome === 'uncertain').length);
    for (let i = maxPos; i < idealLength; i++) idcg += 1 / Math.log2(i + 2);
    apSum += positives.size > 0 ? precSum / Math.min(positives.size, RANKING_CUTOFF) : 1;
    ndcgSum += idcg > 0 ? dcg / idcg : 1;
    if (firstHitRank !== null) {
      firstPosRankSum += firstHitRank;
      firstPosQueueCount++;
    }

    for (const rawRow of queue.ranked) {
      if (typeof rawRow === 'object' && typeof rawRow?.score === 'number' && Number.isFinite(rawRow.score)) {
        const meta = caseById.get(rawRow.caseId);
        if (meta && meta.outcome !== 'uncertain') {
          const y = meta.outcome === 'confirmed' ? 1 : 0;
          const err = rawRow.score - y;
          brierSum += err * err;
          totalRankedWithPrediction++;
          const fam = typeof meta.family === 'string' && meta.family.length > 0 ? meta.family : 'unknown';
          const fAcc = perFamilyAcc.get(fam);
          if (fAcc) {
            fAcc.brierSum += err * err;
            fAcc.probCount++;
          }
        }
      }
    }
  }

  const byFamily = {};
  for (const [fam, acc] of perFamilyAcc) {
    byFamily[fam] = {
      labeledCount: acc.labeledCount,
      eligibleForFamilyGate: acc.labeledCount >= 30,
      recallAt10: acc.positivesTotal > 0 ? acc.tpTop10 / acc.positivesTotal : null,
      brierScore: acc.probCount > 0 ? acc.brierSum / acc.probCount : null,
    };
  }

  return {
    ...base,
    averagePrecisionAt10: queues.length > 0 ? apSum / queues.length : null,
    ndcgAt10: queues.length > 0 ? ndcgSum / queues.length : null,
    meanFirstConfirmedRank: firstPosQueueCount > 0 ? firstPosRankSum / firstPosQueueCount : null,
    selectiveCoverage: totalTop10Slots > 0 ? totalScored / totalTop10Slots : 1,
    priorityOneMisses,
    brierScore: totalRankedWithPrediction > 0 ? brierSum / totalRankedWithPrediction : null,
    byFamily,
  };
}

/**
 * Enforces ACULYX V5-J release/promotion gates (never auto-promotes on insufficient or synthetic data).
 */
export function checkPromotionGates(candidateCard, strongestBaselineCard, meta = {}) {
  const failures = [];
  const rate = n => Number.isFinite(n) && n >= 0 && n <= 1;
  const complete = card => rate(card?.macroPrecisionAt10) && rate(card?.macroRecallAt10) &&
    rate(card?.selectiveCoverage) && Number.isSafeInteger(card?.priorityOneMisses) && card.priorityOneMisses >= 0 &&
    Array.isArray(card?.perQueue) && card.perQueue.every(q => q && typeof q.queueId === 'string' &&
      q.queueId.length > 0 && Number.isSafeInteger(q.judgedCount) && q.judgedCount >= 0) &&
    new Set(card.perQueue.map(q => q.queueId)).size === card.perQueue.length;
  if (meta.isSyntheticCorpus !== false) failures.push('Synthetic or unverified corpus cannot promote a production model.');
  if (!complete(candidateCard) || !complete(strongestBaselineCard)) {
    failures.push('Missing or invalid scorecard measurements.');
    return { promoted: false, failures, precisionAt10Delta: -1, recallAt10Delta: -1 };
  }
  const baselineQueues = new Map(strongestBaselineCard.perQueue.map(q => [q.queueId, q.judgedCount]));
  if (baselineQueues.size !== candidateCard.perQueue.length ||
      candidateCard.perQueue.some(q => baselineQueues.get(q.queueId) !== q.judgedCount)) {
    failures.push('Candidate and baseline queues must match.');
  }
  const distinctMinCases = meta.minDistinctCasesPerQueue ?? 10;
  const qualifiedQueues = (candidateCard.perQueue ?? []).filter((q) => q.judgedCount >= distinctMinCases);
  if (qualifiedQueues.length < 20) {
    failures.push(`Need >= 20 held-out queues with >= ${distinctMinCases} distinct cases (got ${qualifiedQueues.length}).`);
  }
  if (meta.twoConsecutiveFreshBlocks !== true) {
    failures.push('Must pass across two successive fresh review blocks.');
  }
  const pDelta =
    candidateCard.macroPrecisionAt10 !== null && strongestBaselineCard.macroPrecisionAt10 !== null
      ? candidateCard.macroPrecisionAt10 - strongestBaselineCard.macroPrecisionAt10
      : -1;
  if (pDelta < 0.05) {
    failures.push(`Precision@10 gain over strongest baseline must be >= +0.05 (got ${pDelta.toFixed(4)}).`);
  }
  const rDelta =
    candidateCard.macroRecallAt10 !== null && strongestBaselineCard.macroRecallAt10 !== null
      ? candidateCard.macroRecallAt10 - strongestBaselineCard.macroRecallAt10
      : -1;
  if (rDelta < 0) {
    failures.push(`Aggregate Recall@10 must not drop (got ${rDelta.toFixed(4)}).`);
  }
  if ((candidateCard.priorityOneMisses ?? 0) > (strongestBaselineCard.priorityOneMisses ?? 0)) {
    failures.push('Candidate introduced new priority-one misses.');
  }
  if ((candidateCard.selectiveCoverage ?? 0) < 0.8) {
    failures.push(`Scored coverage must be >= 0.80 (got ${(candidateCard.selectiveCoverage ?? 0).toFixed(3)}).`);
  }
  for (const [fam, stats] of Object.entries(candidateCard.byFamily ?? {})) {
    if (!stats.eligibleForFamilyGate) continue;
    const baseStats = strongestBaselineCard.byFamily?.[fam];
    if (baseStats && baseStats.recallAt10 !== null && stats.recallAt10 !== null && stats.recallAt10 < baseStats.recallAt10 - 0.03) {
      failures.push(`Family ${fam} regressed beyond 3pp (${(stats.recallAt10 - baseStats.recallAt10).toFixed(3)}).`);
    }
  }
  if (typeof meta.inferenceP95Ms500 === 'number' && meta.inferenceP95Ms500 > 10) {
    failures.push(`Latency budget exceeded: ${meta.inferenceP95Ms500.toFixed(2)}ms > 10ms.`);
  }
  if (typeof meta.compressedAssetBytes === 'number' && meta.compressedAssetBytes > 100 * 1024) {
    failures.push(`Compressed ML asset size exceeded 100 KiB (${meta.compressedAssetBytes} bytes).`);
  }
  if (!Number.isFinite(meta.inferenceP95Ms500) || meta.inferenceP95Ms500 < 0 ||
      !Number.isSafeInteger(meta.compressedAssetBytes) || meta.compressedAssetBytes <= 0) {
    failures.push('Resource measurements must be present and valid.');
  }
  return {
    promoted: failures.length === 0,
    precisionAt10Delta: pDelta,
    recallAt10Delta: rDelta,
    failures,
  };
}
