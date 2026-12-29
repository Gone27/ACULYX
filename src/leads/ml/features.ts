import type { Lead } from '../types';

export const ML_FEATURE_SCHEMA_VERSION = '1.0.0' as const;

export const ML_FEATURE_NAMES = [
  'isScopeInScope',
  'isScopeOutOfScope',
  'isObservedTier',
  'isWhisperOrWeak',
  'confidenceScore',
  'isHighOrCriticalPotential',
  'isSecretOrAuthOrBodyFamily',
  'hasMediaObservation',
  'mediaIsDocumentOrManifest',
  'mediaIsBareImage',
  'hasSensitiveContextOrTokenClue',
  'hasClassificationOrDispositionConflict',
  'hasCorrelatedRelationOrChain',
  'hasRichSanitizedContext',
] as const;

export type MlFeatureName = (typeof ML_FEATURE_NAMES)[number];

/** Every model input is normalized to [0, 1]; absent or invalid inputs map to 0. */
export const ML_FEATURE_RANGE = Object.fromEntries(
  ML_FEATURE_NAMES.map((name) => [name, { min: 0, max: 1, missing: 0 }]),
) as Record<MlFeatureName, { readonly min: 0; readonly max: 1; readonly missing: 0 }>;

/** Sign constraints enforced during training and artifact validation: +1 >= 0, -1 <= 0, 0 unconstrained. */
export const ML_FEATURE_MONOTONICITY: Record<MlFeatureName, -1 | 0 | 1> = {
  isScopeInScope: 1,
  isScopeOutOfScope: -1,
  isObservedTier: 1,
  isWhisperOrWeak: -1,
  confidenceScore: 1,
  isHighOrCriticalPotential: 1,
  isSecretOrAuthOrBodyFamily: 1,
  hasMediaObservation: 0,
  mediaIsDocumentOrManifest: 1,
  mediaIsBareImage: -1,
  hasSensitiveContextOrTokenClue: 1,
  hasClassificationOrDispositionConflict: 0,
  hasCorrelatedRelationOrChain: 0,
  hasRichSanitizedContext: 0,
};

export const FEATURE_REASON_LABELS: Record<MlFeatureName, string> = {
  isScopeInScope: 'Target is declared in-scope',
  isScopeOutOfScope: 'Target is out-of-scope',
  isObservedTier: 'Directly observed signal tier',
  isWhisperOrWeak: 'Heuristic/whisper signal tier',
  confidenceScore: 'Detector confidence score',
  isHighOrCriticalPotential: 'High/critical potential hypothesis',
  isSecretOrAuthOrBodyFamily: 'High-signal family (credentials/auth/body)',
  hasMediaObservation: 'Passive media/document inventory entry',
  mediaIsDocumentOrManifest: 'Document or streaming manifest class',
  mediaIsBareImage: 'Standalone decorative/bare image clue',
  hasSensitiveContextOrTokenClue: 'Naming or tokenized query clue present (redacted)',
  hasClassificationOrDispositionConflict: 'MIME/suffix or filename conflict present',
  hasCorrelatedRelationOrChain: 'Correlated with sidecar or attack chain',
  hasRichSanitizedContext: 'Retained sanitized context or extracted names',
};

const DOC_OR_MANIFEST_CLASSES = new Set(['pdf', 'office', 'manifest']);

function clampUnit(value: unknown, fallback = 0): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return fallback;
  }
  return Math.max(0, Math.min(1, value));
}

/**
 * Deterministically maps already-sanitized `Lead` metadata to bounded numerical features.
 * Strictly prohibits accessing or embedding raw URLs, credentials, or token strings.
 */
export function extractReviewPriorityFeatures(lead: Lead): Record<MlFeatureName, number> {
  const obs = lead.mediaObservation;
  const resourceClass =
    obs !== undefined && typeof obs.resourceClass === 'string'
      ? obs.resourceClass
      : typeof lead.resourceClass === 'string'
        ? lead.resourceClass
        : '';

  const hasChains = Array.isArray(lead.chainIds) && lead.chainIds.length > 0;
  const hasRelation = obs?.relationType !== undefined && obs.relationType.length > 0;
  const hasNames =
    Array.isArray(lead.evidence?.extractedNames) && lead.evidence.extractedNames.length > 0;
  const hasExcerpt =
    typeof lead.evidence?.sanitizedExcerpt === 'string' &&
    lead.evidence.sanitizedExcerpt.trim().length > 0;

  return {
    isScopeInScope: lead.scopeStatus === 'in-scope' ? 1 : 0,
    isScopeOutOfScope: lead.scopeStatus === 'out-of-scope' ? 1 : 0,
    isObservedTier: lead.tier === 'observed' ? 1 : 0,
    isWhisperOrWeak: lead.tier === 'whisper' || lead.tier === 'weak' ? 1 : 0,
    confidenceScore: clampUnit(lead.confidence, 0.5),
    isHighOrCriticalPotential:
      lead.potential === 'critical' || lead.potential === 'high' ? 1 : 0,
    isSecretOrAuthOrBodyFamily:
      lead.family === 'F1' || lead.family === 'F4' || lead.family === 'F7' ? 1 : 0,
    hasMediaObservation: obs !== undefined ? 1 : 0,
    mediaIsDocumentOrManifest: DOC_OR_MANIFEST_CLASSES.has(resourceClass) ? 1 : 0,
    mediaIsBareImage: obs?.isBareImage === true ? 1 : 0,
    hasSensitiveContextOrTokenClue:
      obs?.hasSensitiveContextClue === true ||
      obs?.sensitiveQueryKeyPresent === true ||
      (obs?.signedUrlFamily !== undefined && obs.signedUrlFamily !== 'none')
        ? 1
        : 0,
    hasClassificationOrDispositionConflict:
      obs?.classificationConflict === true || obs?.dispositionMismatch === true ? 1 : 0,
    hasCorrelatedRelationOrChain: hasRelation || hasChains ? 1 : 0,
    hasRichSanitizedContext: hasExcerpt || hasNames ? 1 : 0,
  };
}

export function vectorizeFeatures(featureMap: Record<MlFeatureName, number>): number[] {
  return ML_FEATURE_NAMES.map((name) => clampUnit(featureMap?.[name], ML_FEATURE_RANGE[name].missing));
}
