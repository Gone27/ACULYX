export interface TrialBlockOutcome {
  correctTasks: number;
  errors: number;
  elapsedMs: number;
  disclosures: number;
}

export interface PairedTrialBlock {
  pairId: string;
  order: 'A-first' | 'B-first';
  offeredTasks: number;
  completedTasks: number;
  interrupted?: boolean | undefined;
  exclusionReason?: string | undefined;
  a: TrialBlockOutcome;
  b: TrialBlockOutcome;
}

export interface ConsistencyRepeatEntry {
  taskId: string;
  firstChoice: string;
  repeatChoice: string;
  elapsedSinceFirstMs: number;
}

export interface UsabilityLedgerSummary {
  offeredBlocks: number;
  completedBlocks: number;
  interruptedBlocks: number;
  excludedBlocks: number;
  exclusionReasons: Record<string, number>;
  remainingPairedBlocks: number;
  totalErrorsIncludingExcluded: number;
  totalDisclosures: number;
  consistencyRepeats: {
    repeatCount: number;
    disagreementCount: number;
  };
}

export interface PairedComparisonReport {
  ledger: UsabilityLedgerSummary;
  totalCorrectA: number;
  totalCorrectB: number;
  medianPairedCorrectDelta: number | null;
  correctDeltaRange: { min: number; max: number } | null;
  medianPairedElapsedDeltaMs: number | null;
  elapsedPercentChange: number | null;
  pairsFavoringB: number;
  pairsFavoringA: number;
  pairsTied: number;
  decision: 'block_privacy' | 'inconclusive' | 'retain_default' | 'improved_confirmed';
  notes: string[];
}

function medianSorted(sorted: readonly number[]): number | null {
  if (sorted.length === 0) return null;
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid] ?? null;
  const left = sorted[mid - 1] ?? 0;
  const right = sorted[mid] ?? 0;
  return (left + right) / 2;
}

/**
 * Evaluates controlled usability A/B pairs with strict separation between
 * privacy failures, block exclusions, solo observations, and confirmation blocks.
 * Never overwrites first responses on 10% delayed consistency repeats.
 */
export function evaluatePairedUsabilityTrial(
  blocks: readonly PairedTrialBlock[],
  repeats: readonly ConsistencyRepeatEntry[] = [],
  confirmationBlocks?: readonly PairedTrialBlock[],
): PairedComparisonReport {
  const exclusionReasons: Record<string, number> = {};
  let completedBlocks = 0;
  let interruptedBlocks = 0;
  let excludedBlocks = 0;
  let totalErrorsIncludingExcluded = 0;
  let totalDisclosures = 0;

  const usable: PairedTrialBlock[] = [];

  for (const block of blocks) {
    totalErrorsIncludingExcluded += block.a.errors + block.b.errors;
    totalDisclosures += block.a.disclosures + block.b.disclosures;
    if (block.interrupted === true) interruptedBlocks++;
    if (block.exclusionReason !== undefined && block.exclusionReason.length > 0) {
      excludedBlocks++;
      exclusionReasons[block.exclusionReason] = (exclusionReasons[block.exclusionReason] ?? 0) + 1;
      continue;
    }
    if (block.interrupted === true) {
      excludedBlocks++;
      exclusionReasons['interrupted'] = (exclusionReasons['interrupted'] ?? 0) + 1;
      continue;
    }
    completedBlocks++;
    usable.push(block);
  }

  let totalCorrectA = 0;
  let totalCorrectB = 0;
  let totalElapsedA = 0;
  let totalElapsedB = 0;
  let pairsFavoringB = 0;
  let pairsFavoringA = 0;
  let pairsTied = 0;
  const correctDeltas: number[] = [];
  const elapsedDeltas: number[] = [];

  for (const pair of usable) {
    totalCorrectA += pair.a.correctTasks;
    totalCorrectB += pair.b.correctTasks;
    totalElapsedA += pair.a.elapsedMs;
    totalElapsedB += pair.b.elapsedMs;
    const dCorrect = pair.b.correctTasks - pair.a.correctTasks;
    const dElapsed = pair.b.elapsedMs - pair.a.elapsedMs;
    correctDeltas.push(dCorrect);
    elapsedDeltas.push(dElapsed);
    if (dCorrect > 0) pairsFavoringB++;
    else if (dCorrect < 0) pairsFavoringA++;
    else pairsTied++;
  }

  const sortedCorrect = [...correctDeltas].sort((x, y) => x - y);
  const sortedElapsed = [...elapsedDeltas].sort((x, y) => x - y);
  const medianPairedCorrectDelta = medianSorted(sortedCorrect);
  const medianPairedElapsedDeltaMs = medianSorted(sortedElapsed);

  const validRepeats = repeats.filter((r) => r.elapsedSinceFirstMs >= 0);
  const disagreementCount = validRepeats.filter((r) => r.firstChoice !== r.repeatChoice).length;

  const ledger: UsabilityLedgerSummary = {
    offeredBlocks: blocks.length,
    completedBlocks,
    interruptedBlocks,
    excludedBlocks,
    exclusionReasons,
    remainingPairedBlocks: usable.length,
    totalErrorsIncludingExcluded,
    totalDisclosures,
    consistencyRepeats: {
      repeatCount: validRepeats.length,
      disagreementCount,
    },
  };

  const notes: string[] = [];
  let decision: PairedComparisonReport['decision'] = 'retain_default';

  if (totalDisclosures > 0) {
    decision = 'block_privacy';
    notes.push('Privacy disclosure detected; block release of the affected change.');
  } else if (usable.length <= 1) {
    decision = 'inconclusive';
    notes.push('Solo or insufficient complete pairs support personal usability observation only.');
  } else if (medianPairedCorrectDelta === null || medianPairedCorrectDelta <= 0) {
    decision = pairsFavoringB > 0 && pairsFavoringA > 0 ? 'inconclusive' : 'retain_default';
    notes.push('Median paired change is not positive; retain existing default.');
  } else if (confirmationBlocks && confirmationBlocks.length > 0) {
    const confirmEval = evaluatePairedUsabilityTrial(confirmationBlocks, []);
    const confirmErrorDelta = confirmationBlocks.reduce((acc, p) => acc + (p.b.errors - p.a.errors), 0);
    if (
      confirmEval.ledger.totalDisclosures === 0 &&
      confirmEval.medianPairedCorrectDelta !== null &&
      confirmEval.medianPairedCorrectDelta > 0 &&
      confirmErrorDelta <= 0
    ) {
      decision = 'improved_confirmed';
      notes.push('Primary measure improved across both initial and confirmation blocks without increasing errors.');
    } else {
      decision = 'retain_default';
      notes.push('Fresh confirmation block did not replicate improvement without error increase; retain existing default.');
    }
  } else {
    decision = 'inconclusive';
    notes.push('Positive initial median requires a second fresh confirmation block before claiming improvement.');
  }

  return {
    ledger,
    totalCorrectA,
    totalCorrectB,
    medianPairedCorrectDelta,
    correctDeltaRange:
      sortedCorrect.length > 0
        ? { min: sortedCorrect[0] ?? 0, max: sortedCorrect[sortedCorrect.length - 1] ?? 0 }
        : null,
    medianPairedElapsedDeltaMs,
    elapsedPercentChange:
      totalElapsedA > 0 ? (100 * (totalElapsedB - totalElapsedA)) / totalElapsedA : null,
    pairsFavoringB,
    pairsFavoringA,
    pairsTied,
    decision,
    notes,
  };
}
