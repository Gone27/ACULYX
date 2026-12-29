import type { Lead, MlShadowAssessment } from '../types';
import { sha256Hex } from '../sieve/mask';
import {
  ML_FEATURE_SCHEMA_VERSION,
  ML_FEATURE_NAMES,
  ML_FEATURE_MONOTONICITY,
  FEATURE_REASON_LABELS,
  extractReviewPriorityFeatures,
  vectorizeFeatures,
  type MlFeatureName,
} from './features';
import { SHADOW_MODEL_ARTIFACT, type MlModelArtifact } from './model-artifact';

export const ML_SHADOW_LABEL = 'ML shadow review hint — not a verified exposure' as const;
const SUPPORTED_MODEL_VERSIONS = new Set<string>(['1.0.0', '1.1.0', '1.2.0']);
const MAX_ABS_WEIGHT = 25;

export interface ArtifactValidationResult {
  valid: boolean;
  reason?: string;
}

function sigmoid(z: number): number {
  if (!Number.isFinite(z)) return Number.NaN;
  if (z >= 0) {
    const e = Math.exp(-z);
    return 1 / (1 + e);
  }
  const e = Math.exp(z);
  return e / (1 + e);
}

/** Raw, unrounded model score. Kept separate from display formatting for trainer parity. */
export function scoreReviewPriorityVector(vector: readonly number[], artifact: Pick<MlModelArtifact, 'weights' | 'bias'>): number {
  if (!Array.isArray(vector) || vector.length !== ML_FEATURE_NAMES.length ||
      !Array.isArray(artifact?.weights) || vector.length !== artifact.weights.length ||
      !Number.isFinite(artifact.bias) || Math.abs(artifact.bias) > MAX_ABS_WEIGHT) return Number.NaN;
  let logit = artifact.bias;
  for (let i = 0; i < vector.length; i++) {
    const feature: unknown = vector[i];
    const weight: unknown = artifact.weights[i];
    if (typeof feature !== 'number' || !Number.isFinite(feature) || feature < 0 || feature > 1 ||
        typeof weight !== 'number' || !Number.isFinite(weight) || Math.abs(weight) > MAX_ABS_WEIGHT) return Number.NaN;
    logit += weight * feature;
  }
  return sigmoid(logit);
}

/**
 * Validates model metadata, schema compatibility, weight bounds, and SHA-256 integrity.
 * Fails closed on unknown versions, altered weights, or schema mismatches.
 */
export function validateModelArtifact(artifact: unknown): ArtifactValidationResult {
  if (artifact === null || typeof artifact !== 'object') {
    return { valid: false, reason: 'missing-artifact' };
  }
  const art = artifact as Partial<MlModelArtifact>;

  if (typeof art.modelVersion !== 'string' || !SUPPORTED_MODEL_VERSIONS.has(art.modelVersion)) {
    return { valid: false, reason: 'unsupported-model-version' };
  }
  if (art.featureSchemaVersion !== ML_FEATURE_SCHEMA_VERSION) {
    return { valid: false, reason: 'feature-schema-mismatch' };
  }
  if (
    !Array.isArray(art.featureNames) ||
    art.featureNames.length !== ML_FEATURE_NAMES.length ||
    ML_FEATURE_NAMES.some((name, i) => name !== art.featureNames?.[i])
  ) {
    return { valid: false, reason: 'feature-names-mismatch' };
  }
  if (
    !Array.isArray(art.weights) ||
    art.weights.length !== ML_FEATURE_NAMES.length ||
    ML_FEATURE_NAMES.some((_, i) => {
      const weight = art.weights?.[i];
      return weight === undefined || !Number.isFinite(weight) || Math.abs(weight) > MAX_ABS_WEIGHT;
    })
  ) {
    return { valid: false, reason: 'invalid-weights' };
  }
  const weights = art.weights as readonly number[];
  for (let i = 0; i < ML_FEATURE_NAMES.length; i++) {
    const fname = ML_FEATURE_NAMES[i];
    const w = weights[i];
    if (fname === undefined || w === undefined) continue;
    const sign = ML_FEATURE_MONOTONICITY[fname];
    if ((sign === 1 && w < 0) || (sign === -1 && w > 0)) {
      return { valid: false, reason: 'monotonicity-violation' };
    }
  }
  if (typeof art.bias !== 'number' || !Number.isFinite(art.bias) || Math.abs(art.bias) > MAX_ABS_WEIGHT) {
    return { valid: false, reason: 'invalid-bias' };
  }
  if (
    typeof art.lowThreshold !== 'number' ||
    typeof art.highThreshold !== 'number' ||
    !Number.isFinite(art.lowThreshold) ||
    !Number.isFinite(art.highThreshold) ||
    art.lowThreshold < 0 ||
    art.highThreshold > 1 ||
    art.lowThreshold >= art.highThreshold
  ) {
    return { valid: false, reason: 'invalid-thresholds' };
  }
  if (typeof art.artifactSha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(art.artifactSha256)) {
    return { valid: false, reason: 'invalid-checksum-format' };
  }

  if (
    art.modelVersion === '1.2.0' &&
    (art.scoreCalibration !== 'uncalibrated-ranking-score' || art.evaluationScope !== 'synthetic-fixture-check-only')
  ) {
    return { valid: false, reason: 'invalid-artifact-metadata' };
  }
  const legacyArtifact = art as Partial<MlModelArtifact> & { holdoutMetrics?: unknown };
  const payloadWithoutChecksum =
    art.modelVersion === '1.2.0'
      ? {
          modelVersion: art.modelVersion,
          featureSchemaVersion: art.featureSchemaVersion,
          corpusVersion: art.corpusVersion,
          trainedAt: art.trainedAt,
          license: art.license,
          scoreCalibration: art.scoreCalibration,
          evaluationScope: art.evaluationScope,
          featureNames: art.featureNames,
          weights: art.weights,
          bias: art.bias,
          lowThreshold: art.lowThreshold,
          highThreshold: art.highThreshold,
          syntheticFixtureMetrics: art.syntheticFixtureMetrics,
        }
      : {
          modelVersion: art.modelVersion,
          featureSchemaVersion: art.featureSchemaVersion,
          corpusVersion: art.corpusVersion,
          trainedAt: art.trainedAt,
          license: art.license,
          featureNames: art.featureNames,
          weights: art.weights,
          bias: art.bias,
          lowThreshold: art.lowThreshold,
          highThreshold: art.highThreshold,
          holdoutMetrics: legacyArtifact.holdoutMetrics,
        };
  const actualSha256 = sha256Hex(JSON.stringify(payloadWithoutChecksum));
  if (actualSha256 !== art.artifactSha256.toLowerCase()) {
    return { valid: false, reason: 'checksum-mismatch' };
  }

  return { valid: true };
}

function deterministicFallbackAssessment(lead: Lead, reasonCode: string): MlShadowAssessment {
  const isHigh = lead?.potential === 'critical' || lead?.potential === 'high';
  return {
    reviewPriority: isHigh ? 'elevated' : 'uncertain',
    score: isHigh ? 0.75 : 0.5,
    status: 'fallback',
    modelVersion: 'fallback-deterministic',
    featureSchemaVersion: ML_FEATURE_SCHEMA_VERSION,
    reasons: [`Fallback to deterministic baseline (${reasonCode})`],
    label: ML_SHADOW_LABEL,
    shadowOnly: true,
  };
}

const VALIDATED_DEFAULT_ARTIFACT = validateModelArtifact(SHADOW_MODEL_ARTIFACT);

/**
 * Local, bounded shadow-mode ML inference for review-priority estimation.
 * Never mutates grades, verdicts, scope decisions, or network state, and fails
 * closed to deterministic fallback if the artifact checksum or input is invalid.
 */
export function evaluateLeadReviewPriorityShadow(
  lead: Lead,
  artifactOverride?: unknown,
): MlShadowAssessment {
  if (lead === null || typeof lead !== 'object' || typeof lead.id !== 'string' || !lead.id.trim() ||
      !Number.isFinite(lead.confidence) || lead.confidence < 0 || lead.confidence > 1 ||
      !['in-scope', 'out-of-scope', 'unknown'].includes(lead.scopeStatus) ||
      !['observed', 'strong', 'weak', 'whisper'].includes(lead.tier) ||
      !['critical', 'high', 'medium', 'low', 'info'].includes(lead.potential)) {
    return deterministicFallbackAssessment(lead, 'malformed-lead');
  }

  const usingDefault = artifactOverride === undefined;
  const validation = usingDefault ? VALIDATED_DEFAULT_ARTIFACT : validateModelArtifact(artifactOverride);
  if (!validation.valid) {
    return deterministicFallbackAssessment(lead, validation.reason ?? 'invalid-artifact');
  }

  const artifact = (usingDefault ? SHADOW_MODEL_ARTIFACT : artifactOverride) as MlModelArtifact;

  try {
    const featureMap = extractReviewPriorityFeatures(lead);
    const x = vectorizeFeatures(featureMap);
    const contributions: Array<{ name: MlFeatureName; impact: number }> = [];

    for (let i = 0; i < x.length; i++) {
      const w = artifact.weights[i] ?? 0;
      const v = x[i] ?? 0;
      const contrib = w * v;
      const fname = artifact.featureNames[i];
      if (fname !== undefined && v > 0) {
        contributions.push({ name: fname, impact: contrib });
      }
    }

    const rawScore = scoreReviewPriorityVector(x, artifact);
    if (!Number.isFinite(rawScore)) return deterministicFallbackAssessment(lead, 'invalid-score');
    const score = Math.round(rawScore * 1000) / 1000;
    let reviewPriority: MlShadowAssessment['reviewPriority'] = 'uncertain';
    if (rawScore >= artifact.highThreshold) {
      reviewPriority = 'elevated';
    } else if (rawScore <= artifact.lowThreshold) {
      reviewPriority = 'standard';
    }

    const positiveReasons = contributions
      .filter((c) => (reviewPriority === 'standard' ? c.impact < 0 : c.impact > 0))
      .sort((a, b) => Math.abs(b.impact) - Math.abs(a.impact))
      .slice(0, 3)
      .map((c) => FEATURE_REASON_LABELS[c.name]);

    return {
      reviewPriority,
      score,
      status: 'scored',
      modelVersion: artifact.modelVersion,
      featureSchemaVersion: artifact.featureSchemaVersion,
      reasons: positiveReasons.length > 0 ? positiveReasons : ['Uncalibrated metadata ranking score'],
      label: ML_SHADOW_LABEL,
      shadowOnly: true,
    };
  } catch {
    return deterministicFallbackAssessment(lead, 'inference-error');
  }
}

export function applyShadowMlToLeads(leads: Lead[], enabled: boolean): Lead[] {
  if (!enabled) {
    return leads;
  }
  return leads.map((lead) => ({
    ...lead,
    mlShadowAssessment: evaluateLeadReviewPriorityShadow(lead),
  }));
}
