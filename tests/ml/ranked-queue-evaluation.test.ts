import { describe, expect, it } from 'vitest';
import { compareRankedQueues, evaluateRankedQueues, type QueueOutcome } from '../../scripts/ml/evaluate-ranked-queues.mjs';

function judged(ids: string[], positives: string[] = []): { caseId: string; outcome: QueueOutcome }[] {
  return ids.map((caseId) => ({ caseId, outcome: positives.includes(caseId) ? 'confirmed' : 'not-confirmed' }));
}

describe('offline ranked-queue V5-J evaluation', () => {
  it('counts unique confirmed cases while duplicate rankings still consume top-ten slots', () => {
    const cases = judged(Array.from({ length: 12 }, (_, i) => `c${i}`), ['c0', 'c1', 'c10']);
    const result = evaluateRankedQueues([{ queueId: 'q', ranked: ['c0', 'c0', 'c2', 'c3', 'c4', 'c5', 'c6', 'c7', 'c8', 'c9', 'c1', 'c10'], cases }]);
    expect(result.perQueue[0]).toMatchObject({
      rankedCount: 12,
      retrievedPositiveCases: 1,
      precisionAt10: 0.1,
      precisionDenominator: 10,
      recallAt10: 1 / 3,
      falseNegativesAt10: 2,
    });
    expect(result.fullQueues).toEqual({ count: 1, macroPrecisionAt10: 0.1 });
  });

  it('reports short queues separately and uses their available slots as precision denominator', () => {
    const result = evaluateRankedQueues([{ queueId: 'short', ranked: ['a', 'b', 'c'], cases: judged(['a', 'b', 'c', 'd'], ['a', 'd']) }]);
    expect(result.shortQueues).toEqual({ count: 1, macroPrecisionAt10: 1 / 3 });
    expect(result.fullQueues.count).toBe(0);
    expect(result.positiveQueues.macroRecallAt10).toBe(0.5);
    expect(result.perQueue[0]?.precisionDenominator).toBe(3);
  });

  it('keeps zero-positive queue recall undefined and excludes it from recall macro average', () => {
    const queues = [
      { queueId: 'none', ranked: ['a', 'b'], cases: judged(['a', 'b']) },
      { queueId: 'yes', ranked: ['c', 'd'], cases: judged(['c', 'd'], ['d']) },
    ];
    const result = evaluateRankedQueues(queues);
    expect(result.zeroPositiveQueues.count).toBe(1);
    expect(result.perQueue[0]?.recallAt10).toBeNull();
    expect(result.macroRecallAt10).toBe(1);
  });

  it('produces paired deltas only on identical queue IDs and labels', () => {
    const cases = judged(['a', 'b', 'c'], ['b']);
    const baseline = [{ queueId: 'q', ranked: ['a', 'b', 'c'], cases }];
    const candidate = [{ queueId: 'q', ranked: ['b', 'a', 'c'], cases }];
    const compared = compareRankedQueues(candidate, baseline);
    expect(compared.comparison.macroPrecisionAt10Delta).toBe(0);
    expect(compared.comparison.macroRecallAt10Delta).toBe(0);
    expect(compared.comparison.pairedDeltas[0]).toMatchObject({ precisionAt10Delta: 0, recallAt10Delta: 0 });
    const baselineQueue = baseline[0];
    if (baselineQueue === undefined) throw new Error('Expected baseline queue');
    expect(() => compareRankedQueues(candidate, [{ ...baselineQueue, queueId: 'other' }])).toThrow(/same queue IDs/);
    expect(() => compareRankedQueues(candidate, [{ ...baselineQueue, cases: judged(['a', 'b', 'c'], ['a']) }])).toThrow(/labels differ/);
  });

  it('rejects unjudged ranked IDs, duplicate judged labels, and duplicate queue IDs', () => {
    expect(() => evaluateRankedQueues([{ queueId: 'q', ranked: ['missing'], cases: judged(['a']) }])).toThrow(/unjudged/);
    expect(() => evaluateRankedQueues([{ queueId: 'q', ranked: [], cases: [...judged(['a']), ...judged(['a'])] }])).toThrow(/duplicate judged/);
    expect(() => evaluateRankedQueues([
      { queueId: 'q', ranked: [], cases: [] },
      { queueId: 'q', ranked: [], cases: [] },
    ])).toThrow(/Duplicate queueId/);
  });
});
