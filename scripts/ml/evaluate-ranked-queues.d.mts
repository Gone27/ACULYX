export type QueueOutcome = 'confirmed' | 'not-confirmed' | 'uncertain';
export interface JudgedCase {
  caseId: string;
  outcome: QueueOutcome;
  family?: string;
  priorityOne?: boolean;
}
export interface RankedQueue {
  queueId: string;
  ranked: Array<string | { caseId: string; score?: number; abstained?: boolean }>;
  cases: JudgedCase[];
}
export interface QueueScore {
  queueId: string;
  rankedCount: number;
  judgedCount: number;
  positiveCases: number;
  retrievedPositiveCases: number;
  precisionAt10: number | null;
  precisionDenominator: number;
  precisionGroup: 'full' | 'short';
  recallAt10: number | null;
  recallGroup: 'positive' | 'zero-positive';
  falseNegativesAt10: number;
}
export function evaluateRankedQueues(queues: RankedQueue[]): {
  cutoff: 10;
  queueCount: number;
  macroPrecisionAt10: number | null;
  macroRecallAt10: number | null;
  fullQueues: { count: number; macroPrecisionAt10: number | null };
  shortQueues: { count: number; macroPrecisionAt10: number | null };
  zeroPositiveQueues: { count: number };
  positiveQueues: { count: number; macroRecallAt10: number | null };
  falseNegativesAt10: number;
  perQueue: QueueScore[];
};
export function compareRankedQueues(candidateQueues: RankedQueue[], baselineQueues: RankedQueue[]): {
  candidate: ReturnType<typeof evaluateRankedQueues>;
  baseline: ReturnType<typeof evaluateRankedQueues>;
  comparison: {
    pairedQueueCount: number;
    macroPrecisionAt10Delta: number | null;
    macroRecallAt10Delta: number | null;
    meanPairedPrecisionAt10Delta: number | null;
    meanPairedRecallAt10Delta: number | null;
    falseNegativesAt10Delta: number;
    pairedDeltas: Array<{
      queueId: string;
      precisionAt10Delta: number | null;
      recallAt10Delta: number | null;
      falseNegativesAt10Delta: number;
    }>;
  };
};
export interface FamilyScoreStats {
  labeledCount: number;
  eligibleForFamilyGate: boolean;
  recallAt10: number | null;
  brierScore: number | null;
}
export type FullScorecardResult = ReturnType<typeof evaluateRankedQueues> & {
  averagePrecisionAt10: number | null;
  ndcgAt10: number | null;
  meanFirstConfirmedRank: number | null;
  selectiveCoverage: number;
  priorityOneMisses: number;
  brierScore: number | null;
  byFamily: Record<string, FamilyScoreStats>;
};
export function evaluateFullScorecard(queues: RankedQueue[]): FullScorecardResult;
export function checkPromotionGates(
  candidateCard: FullScorecardResult,
  strongestBaselineCard: FullScorecardResult,
  meta?: {
    minDistinctCasesPerQueue?: number;
    twoConsecutiveFreshBlocks?: boolean;
    inferenceP95Ms500?: number;
    compressedAssetBytes?: number;
    isSyntheticCorpus?: boolean;
  },
): {
  promoted: boolean;
  precisionAt10Delta: number;
  recallAt10Delta: number;
  failures: string[];
};
export const RANKING_CUTOFF: 10;
