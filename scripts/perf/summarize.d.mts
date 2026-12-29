export interface PercentileStats {
  count: number;
  median: number | null;
  p95: number | null;
  max: number | null;
  min: number | null;
}

export interface PerformanceSampleRecord {
  build_id: string;
  browser: string;
  workload: string;
  seed: number;
  run: number;
  sample: number;
  cold_or_warm: 'cold' | 'warm';
  duration_ms: number | null;
  bytes: number | null;
  baseline_heap_bytes: number | null;
  peak_heap_bytes: number | null;
  settled_heap_bytes: number | null;
  longest_task_ms: number | null;
  status: 'ok' | 'timeout' | 'error';
}

export function computePercentileStats(values: readonly (number | null | undefined)[]): PercentileStats;
export function computeRelativeChange(
  baseline: number | null,
  candidate: number | null,
): { kind: 'percent' | 'zero_baseline' | 'unavailable'; percent: number | null; absoluteDiff: number | null };
export function computeRetainedMemory(
  baselineHeapBytes: number | null | undefined,
  settledHeapBytes: number | null | undefined,
): number | 'unavailable';
export function computePairedShadowCost(
  disabledTimesMs: readonly number[],
  enabledTimesMs: readonly number[],
): { pairedCount: number; stats: PercentileStats; deltas: number[] };
export function summarizePerformanceRuns(
  records: readonly PerformanceSampleRecord[],
  options?: { minWarmSamplesPerRun?: number; shadowAssetDeltaBytes?: number; privacyFailures?: number },
): {
  summaries: Array<Record<string, unknown>>;
  gateViolations: Array<{ gate: string; decision: string; detail: string }>;
  unverifiedCount: number;
};
