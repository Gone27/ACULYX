export const EXPORT_FEATURE_NAMES: readonly string[];

export interface AnonymizedMlRow {
  caseKey: string;
  programGroupKey: string;
  featureSchemaVersion: string;
  split: 'train' | 'val' | 'holdout';
  reviewLabel: 'high-review' | 'low-review' | 'uncertain';
  vulnerabilityDisposition: string;
  dispositionReason: string;
  reviewerConfidence: string;
  reviewerCount: number;
  humanReviewed: boolean;
  corpusOrigin: string;
  family: string;
  coarseDayBucket: string;
  reviewUsefulness: string;
  isScopeInScope: number;
  isScopeOutOfScope: number;
  isObservedTier: number;
  isWhisperOrWeak: number;
  confidenceScore: number;
  isHighOrCriticalPotential: number;
  isSecretOrAuthOrBodyFamily: number;
  hasMediaObservation: number;
  mediaIsDocumentOrManifest: number;
  mediaIsBareImage: number;
  hasSensitiveContextOrTokenClue: number;
  hasClassificationOrDispositionConflict: number;
  hasCorrelatedRelationOrChain: number;
  hasRichSanitizedContext: number;
}

export function buildAnonymizedRowsFromV3Export(exportJson: unknown, salt?: string): AnonymizedMlRow[];
export function buildAnonymizedRowsFromSyntheticCorpus(): AnonymizedMlRow[];
export function verifyLeakageSafeDataset(rows: readonly AnonymizedMlRow[]): {
  totalRows: number;
  uniqueGroups: number;
  splitIsolationVerified: boolean;
};
export function serializeDatasetCsv(rows: readonly AnonymizedMlRow[]): string;
export function serializeDatasetJson(rows: readonly AnonymizedMlRow[]): string;
