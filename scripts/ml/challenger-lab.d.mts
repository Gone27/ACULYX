import type { FullScorecardResult, checkPromotionGates } from './evaluate-ranked-queues.mjs';

export function scoreBaselineOldPanelSeverity(features: Record<string, number>): number;
export function scoreBaselineWorkerPriority(features: Record<string, number>): number;
export function scoreBaselinePotentialOnly(features: Record<string, number>): number;
export function fitLogisticChallenger(
  trainRows: Array<{ label: string; features: Record<string, number> }>,
  opts?: { l2?: number; epochs?: number; lr?: number; dropIndices?: Set<number> },
): { weights: number[]; bias: number };
export function runChallengerAndBaselineEvaluation(): {
  baselines: {
    oldPanelSeverity: FullScorecardResult;
    workerPriority: FullScorecardResult;
    potentialOnly: FullScorecardResult;
  };
  gridResults: Array<{
    l2: number;
    precisionAt10: number | null;
    recallAt10: number | null;
    ndcgAt10: number | null;
  }>;
  ablations: {
    allFeatures: FullScorecardResult;
    withoutMediaFeatures: FullScorecardResult;
    withoutScopeFeatures: FullScorecardResult;
  };
  compressedAssetBytes: number;
  promotionCheck: ReturnType<typeof checkPromotionGates>;
};
