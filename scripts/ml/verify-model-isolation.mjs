import { performance } from 'node:perf_hooks';
import {
  ML_FEATURE_NAMES,
  ML_FEATURE_SCHEMA_VERSION,
} from '../../src/leads/ml/features.ts';
import { SHADOW_MODEL_ARTIFACT } from '../../src/leads/ml/model-artifact.ts';
import {
  applyShadowMlToLeads,
  scoreReviewPriorityVector,
  validateModelArtifact,
} from '../../src/leads/ml/inference.ts';
import { rankLeads } from '../../src/leads/ranking/ranking.ts';

/** Builds a fixed synthetic numeric 14-feature batch deterministically. */
export function buildSyntheticNumericBatch(count = 500) {
  const batch = [];
  for (let i = 0; i < count; i++) {
    const vec = ML_FEATURE_NAMES.map((_, col) => {
      const val = ((i * 37 + col * 13) % 100) / 100;
      return Math.round(val * 1000) / 1000;
    });
    batch.push(vec);
  }
  return batch;
}

/**
 * Validates compatibility edge cases explicitly with structured reason codes
 * without logging sensitive or raw inputs or disrupting the deterministic baseline.
 */
export function checkModelCompatibility(artifact, schemaVersion, numericVector) {
  const artResult = validateModelArtifact(artifact);
  if (!artResult.valid) {
    const reasonCode =
      artResult.reason === 'feature-schema-mismatch' || artResult.reason === 'unsupported-model-version'
        ? 'unsupported_schema'
        : 'unavailable';
    return { status: 'unavailable', reasonCode, deterministicQueueIntact: true };
  }
  if (schemaVersion !== ML_FEATURE_SCHEMA_VERSION) {
    return { status: 'unavailable', reasonCode: 'unsupported_schema', deterministicQueueIntact: true };
  }
  if (
    !Array.isArray(numericVector) ||
    numericVector.length !== ML_FEATURE_NAMES.length ||
    numericVector.some((v) => typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 1)
  ) {
    return { status: 'unavailable', reasonCode: 'invalid_input', deterministicQueueIntact: true };
  }
  const score = scoreReviewPriorityVector(numericVector, artifact);
  if (!Number.isFinite(score)) {
    return { status: 'unavailable', reasonCode: 'invalid_input', deterministicQueueIntact: true };
  }
  return { status: 'scored', score, deterministicQueueIntact: true };
}

/**
 * Verifies the shipping ML artifact in isolation (Reproducibility, Compatibility,
 * Isolation from deterministic ordering, and Resource cost on 500 numeric inputs).
 */
export function runIsolatedModelVerification(sampleLeads = [], batchCount = 500) {
  const artifactValidation = validateModelArtifact(SHADOW_MODEL_ARTIFACT);
  const batch = buildSyntheticNumericBatch(batchCount);

  const runPass = () => batch.map((vec) => scoreReviewPriorityVector(vec, SHADOW_MODEL_ARTIFACT));
  const pass1 = runPass();
  const pass2 = runPass();

  let maxDrift = 0;
  for (let i = 0; i < pass1.length; i++) {
    const diff = Math.abs((pass1[i] ?? 0) - (pass2[i] ?? 0));
    if (diff > maxDrift) maxDrift = diff;
  }

  // Compatibility fixtures
  const validFixture = checkModelCompatibility(SHADOW_MODEL_ARTIFACT, ML_FEATURE_SCHEMA_VERSION, batch[0]);
  const missingField = checkModelCompatibility(SHADOW_MODEL_ARTIFACT, ML_FEATURE_SCHEMA_VERSION, batch[0]?.slice(0, 13));
  const wrongSchema = checkModelCompatibility(SHADOW_MODEL_ARTIFACT, '99.0.0', batch[0]);
  const nonFinite = checkModelCompatibility(SHADOW_MODEL_ARTIFACT, ML_FEATURE_SCHEMA_VERSION, [Number.NaN, ...batch[0].slice(1)]);
  const badDigest = checkModelCompatibility(
    { ...SHADOW_MODEL_ARTIFACT, artifactSha256: '0'.repeat(64) },
    ML_FEATURE_SCHEMA_VERSION,
    batch[0],
  );

  // Isolation check against deterministic lead ordering
  const deterministicRanked = rankLeads(sampleLeads);
  const deterministicIds = deterministicRanked.map((l) => l.id);
  const withShadowOff = applyShadowMlToLeads(deterministicRanked, false);
  const withShadowOn = applyShadowMlToLeads(deterministicRanked, true);
  const orderPreserved =
    deterministicIds.join(',') === withShadowOff.map((l) => l.id).join(',') &&
    deterministicIds.join(',') === withShadowOn.map((l) => l.id).join(',');

  // Paired timing across warm 500-input synthetic numeric batch
  const tDisabledStart = performance.now();
  let sink = 0;
  for (const vec of batch) sink += vec[0] ?? 0;
  const disabledMs = performance.now() - tDisabledStart;

  const tEnabledStart = performance.now();
  for (const vec of batch) sink += scoreReviewPriorityVector(vec, SHADOW_MODEL_ARTIFACT);
  const enabledMs = performance.now() - tEnabledStart;
  if (sink < 0) throw new Error('unreachable');

  return {
    artifactSha256: SHADOW_MODEL_ARTIFACT.artifactSha256,
    schemaVersion: ML_FEATURE_SCHEMA_VERSION,
    artifactValid: artifactValidation.valid,
    reproducible: maxDrift === 0,
    maxDrift,
    compatibility: { validFixture, missingField, wrongSchema, nonFinite, badDigest },
    isolationOrderPreserved: orderPreserved,
    batchCount,
    disabledMs,
    enabledMs,
    addedMs: enabledMs - disabledMs,
  };
}
