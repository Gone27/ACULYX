export interface EvalMetrics {
  totalRows: number;
  labeledRows: number;
  uncertainLabelRows: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  abstained: number;
  abstainedOnUncertain: number;
  coverageOnLabeled: number;
  precision: number;
  precision95CI: { low: number; high: number };
  recall: number;
  recall95CI: { low: number; high: number };
  f1: number;
  fpr: number;
  fnr: number;
  brierScore: number | null;
}

export function wilson95CI(successes: number, total: number): { low: number; high: number };
export function computeArtifactChecksum(artifactWithoutChecksum: Record<string, unknown>): string;
export function runPipeline(options?: { writeOutputs?: boolean }): {
  fullArtifact: Record<string, unknown> & { artifactSha256: string };
  baselineVal: EvalMetrics;
  mlVal: EvalMetrics;
  baselineHoldout: EvalMetrics;
  mlHoldout: EvalMetrics;
  beatsBaseline: boolean;
};
