export const CORPUS_VERSION: string;
export const FEATURE_SCHEMA_VERSION: string;
export const CORPUS_NATURE: string;
export const GENERALIZATION_CLAIM: string;
export const FEATURE_NAMES: readonly string[];
export const FEATURE_MONOTONICITY: Record<string, -1 | 0 | 1>;

export interface CorpusRow {
  id: string;
  split: 'train' | 'val' | 'holdout';
  siteTemplateId: string;
  label: 'high-review' | 'low-review' | 'uncertain';
  provenance: string;
  features: Record<string, number>;
}

export interface ClassificationEvalCase {
  id: string;
  siteTemplateId: string;
  url: string;
  observedVia: string;
  sourceName: string;
  relationHint?: string;
  mime?: string;
  expectedClass: string;
  expectConflict?: boolean;
}

export const LABELED_CORPUS: CorpusRow[];
export const CLASSIFICATION_EVAL_CASES: ClassificationEvalCase[];
