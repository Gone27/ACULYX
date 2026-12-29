import { describe, it, expect } from 'vitest';
import {
  CORPUS_VERSION,
  CORPUS_NATURE,
  GENERALIZATION_CLAIM,
  FEATURE_SCHEMA_VERSION,
  FEATURE_NAMES,
  FEATURE_MONOTONICITY,
  LABELED_CORPUS,
  CLASSIFICATION_EVAL_CASES,
} from '../../scripts/ml/corpus.mjs';
import { runPipeline, computeArtifactChecksum } from '../../scripts/ml/train-review-priority.mjs';
import * as trainerModule from '../../scripts/ml/train-review-priority.mjs';
import { classifyMediaCandidate } from '../../src/leads/detectors/media-classifier';
import { ML_FEATURE_NAMES, ML_FEATURE_SCHEMA_VERSION, ML_FEATURE_MONOTONICITY, ML_FEATURE_RANGE, vectorizeFeatures } from '../../src/leads/ml/features';
import { SHADOW_MODEL_ARTIFACT } from '../../src/leads/ml/model-artifact';
import {
  validateModelArtifact,
  evaluateLeadReviewPriorityShadow,
  applyShadowMlToLeads,
  scoreReviewPriorityVector,
} from '../../src/leads/ml/inference';
import { applyPassiveVerdicts } from '../../src/leads/verify/passive';
import { rankLeads } from '../../src/leads/ranking/ranking';
import { computeScore } from '../../src/rules/scoring';
import type { Lead, Masked } from '../../src/leads/types';

const { vectorizeRow, scoreFeatureVector, priorityForRawScore } = trainerModule as unknown as {
  vectorizeRow: (row: { id: string; features: Record<string, number> }) => number[];
  scoreFeatureVector: (vector: number[], weights: number[], bias: number) => number;
  priorityForRawScore: (score: number, low?: number, high?: number) => 'standard' | 'uncertain' | 'elevated';
};

function makeLead(overrides: Partial<Lead> = {}): Lead {
  return {
    id: 'LD-ML-1',
    ruleId: 'MEDIA-CLASS-001',
    family: 'F8',
    subtype: 'media-resource',
    resourceClass: 'pdf',
    tier: 'observed',
    potential: 'low',
    confidence: 0.85,
    title: 'PDF Resource Reference Observed: q4-payroll.pdf',
    needs: ['confirm authorization'],
    doesNotProve: ['unauthorized exposure'],
    evidence: {
      preview: 'https://app.example.com/q4-payroll.pdf' as Masked<string>,
      location: 'https://app.example.com/q4-payroll.pdf' as Masked<string>,
      sanitizedExcerpt: 'Resource class: pdf\nQuery/Token Clues: aws-presigned',
    },
    tags: ['media-resource', 'class:pdf'],
    scopeStatus: 'in-scope',
    timestamp: Date.now(),
    origin: 'https://app.example.com',
    url: 'https://app.example.com/q4-payroll.pdf',
    sourceSensor: 'S2',
    mediaObservation: {
      mediaSpecVersion: '1.0',
      resourceClass: 'pdf',
      subtype: 'media-resource',
      observedVia: 'dom-attribute',
      observationKind: 'declared-reference',
      sourceName: 'href',
      sanitizedUrl: 'https://app.example.com/q4-payroll.pdf',
      identity: '0123456789abcdef0123456789abcdef',
      variantCount: 1,
      evidenceStage: 'classified',
      hadQuery: true,
      sensitiveQueryKeyPresent: true,
      queryRedacted: true,
      signedUrlFamily: 'aws-sigv4',
      evidenceStates: ['observed-in-page', 'declared-reference', 'access-not-checked'],
      scopeStatus: 'in-scope',
      documentGeneration: 1,
      routeGeneration: 1,
      observedAt: Date.now(),
      isBareImage: false,
      hasSensitiveContextClue: true,
    },
    ...overrides,
  };
}

describe('Phase 3 Deterministic Media Benchmark & Phase 4 Local Shadow ML', () => {
  it('verifies Phase 3 deterministic classification corpus across resource classes and conflicts', () => {
    let exactMatches = 0;
    let conflictChecks = 0;
    for (const c of CLASSIFICATION_EVAL_CASES) {
      const classified = classifyMediaCandidate(
        {
          rawUrl: c.url,
          observedVia: c.observedVia as 'dom-attribute' | 'resource-timing',
          observationKind: 'declared-reference',
          sourceName: c.sourceName,
          ...(c.relationHint !== undefined ? { relationHint: c.relationHint as 'track' } : {}),
        },
        c.mime !== undefined ? { url: c.url, mimeType: c.mime } : undefined,
      );
      expect(classified).not.toBeNull();
      if (classified?.resourceClass === c.expectedClass) {
        exactMatches++;
      }
      if (c.expectConflict === true) {
        expect(classified?.classificationConflict).toBe(true);
        conflictChecks++;
      }
    }
    expect(exactMatches).toBe(CLASSIFICATION_EVAL_CASES.length);
    expect(conflictChecks).toBeGreaterThan(0);
  });

  it('enforces disjoint site-template splits, synthetic fixture sanity checks, and explicit abstention denominators', () => {
    expect(CORPUS_VERSION).toBe('1.0.0');
    expect(CORPUS_NATURE).toBe('synthetic-authored-fixture');
    expect(GENERALIZATION_CLAIM).toContain('synthetic authored fixtures');
    expect(FEATURE_SCHEMA_VERSION).toBe(ML_FEATURE_SCHEMA_VERSION);
    expect([...FEATURE_NAMES]).toEqual([...ML_FEATURE_NAMES]);
    expect(SHADOW_MODEL_ARTIFACT.scoreCalibration).toBe('uncalibrated-ranking-score');
    expect(SHADOW_MODEL_ARTIFACT.evaluationScope).toBe('synthetic-fixture-check-only');

    // Verify no siteTemplateId spans multiple splits and no raw secret-like tokens appear in corpus rows
    const splitByTemplate = new Map<string, string>();
    for (const row of LABELED_CORPUS) {
      const prev = splitByTemplate.get(row.siteTemplateId);
      if (prev !== undefined) {
        expect(prev).toBe(row.split);
      }
      splitByTemplate.set(row.siteTemplateId, row.split);
      expect(JSON.stringify(row)).not.toMatch(/https?:\/\/|ghp_|AKIA|Bearer\s+/);
    }

    const pipelineRes = runPipeline({ writeOutputs: false });
    expect(pipelineRes.fixtureCheckPassed).toBe(true);
    expect(pipelineRes.mlHoldout.f1).toBeGreaterThan(pipelineRes.baselineHoldout.f1);
    expect(pipelineRes.mlHoldout.labeledRows).toBe(
      pipelineRes.mlHoldout.tp + pipelineRes.mlHoldout.fp + pipelineRes.mlHoldout.fn + pipelineRes.mlHoldout.tn,
    );
    expect(pipelineRes.mlHoldout.labeledRows + pipelineRes.mlHoldout.uncertainLabelRows).toBe(pipelineRes.mlHoldout.totalRows);
    expect(pipelineRes.mlHoldout.abstainedOnLabeled + pipelineRes.mlHoldout.abstainedOnUncertain).toBe(
      pipelineRes.mlHoldout.totalModelAbstentions,
    );
    expect(pipelineRes.mlHoldout.coverageOnLabeled).toBe(
      Math.round(((pipelineRes.mlHoldout.labeledRows - pipelineRes.mlHoldout.abstainedOnLabeled) / pipelineRes.mlHoldout.labeledRows) * 1000) / 1000,
    );
    expect(pipelineRes.fullArtifact.artifactSha256).toBe(SHADOW_MODEL_ARTIFACT.artifactSha256);
  });

  it('validates artifact checksum and fails closed on corrupt/tampered artifacts or malformed inputs', () => {
    expect(validateModelArtifact(SHADOW_MODEL_ARTIFACT)).toEqual({ valid: true });

    const tamperedChecksum = {
      ...SHADOW_MODEL_ARTIFACT,
      artifactSha256: '0'.repeat(64),
    };
    expect(validateModelArtifact(tamperedChecksum)).toEqual({
      valid: false,
      reason: 'checksum-mismatch',
    });
    const fallbackFromChecksum = evaluateLeadReviewPriorityShadow(makeLead(), tamperedChecksum);
    expect(fallbackFromChecksum.status).toBe('fallback');

    const badSchema = {
      ...SHADOW_MODEL_ARTIFACT,
      featureSchemaVersion: '9.9.9',
    };
    expect(validateModelArtifact(badSchema)).toEqual({
      valid: false,
      reason: 'feature-schema-mismatch',
    });

    const nanWeights = {
      ...SHADOW_MODEL_ARTIFACT,
      weights: SHADOW_MODEL_ARTIFACT.weights.map((w, idx) => (idx === 0 ? Number.NaN : w)),
    };
    expect(evaluateLeadReviewPriorityShadow(makeLead(), nanWeights).status).toBe('fallback');

    const malformedLeadRes = evaluateLeadReviewPriorityShadow(null as unknown as Lead);
    expect(malformedLeadRes.status).toBe('fallback');
    expect(malformedLeadRes.shadowOnly).toBe(true);
  });

  it('rejects impossible values, sparse parameters and malformed lead metadata', () => {
    const art = SHADOW_MODEL_ARTIFACT;
    const vector = ML_FEATURE_NAMES.map(() => 0.5);
    for (const value of [-0.01, 1.01, Number.POSITIVE_INFINITY, Number.NaN]) {
      expect(scoreReviewPriorityVector([value, ...vector.slice(1)], art)).toBeNaN();
      expect(evaluateLeadReviewPriorityShadow(makeLead({ confidence: value })).status).toBe('fallback');
    }
    for (const value of [26, -26, Number.NaN, Number.NEGATIVE_INFINITY]) {
      expect(scoreReviewPriorityVector(vector, { ...art, bias: value })).toBeNaN();
      expect(scoreReviewPriorityVector(vector, { ...art, weights: [value, ...art.weights.slice(1)] })).toBeNaN();
    }
    const weights = new Array<number>(art.weights.length);
    expect(validateModelArtifact({ ...art, weights }).reason).toBe('invalid-weights');
    expect(scoreReviewPriorityVector(vector, { ...art, weights })).toBeNaN();
    expect(scoreReviewPriorityVector([], { weights: [], bias: 0 })).toBeNaN();
    expect(evaluateLeadReviewPriorityShadow(makeLead({ id: '  ' })).status).toBe('fallback');
    expect(evaluateLeadReviewPriorityShadow(makeLead({ scopeStatus: 'unknown' })).status).toBe('scored');
  });

  it('checks corpus feature order/ranges and runtime/trainer raw scores on 10,000 seeded vectors', () => {
    expect(FEATURE_NAMES).toEqual(ML_FEATURE_NAMES);
    expect(Object.keys(FEATURE_MONOTONICITY)).toEqual([...ML_FEATURE_NAMES]);
    expect(Object.keys(ML_FEATURE_RANGE)).toEqual([...ML_FEATURE_NAMES]);
    for (const name of ML_FEATURE_NAMES) expect(ML_FEATURE_RANGE[name]).toEqual({ min: 0, max: 1, missing: 0 });
    for (const row of LABELED_CORPUS) {
      expect(Object.keys(row.features)).toEqual([...ML_FEATURE_NAMES]);
      expect(vectorizeRow(row)).toHaveLength(ML_FEATURE_NAMES.length);
      expect(vectorizeRow(row).every((v: number) => Number.isFinite(v) && v >= 0 && v <= 1)).toBe(true);
    }
    const firstRow = LABELED_CORPUS[0];
    if (firstRow === undefined) throw new Error('Expected a labeled corpus row');
    const badFeatures: Record<string, number> = { ...firstRow.features };
    delete badFeatures.confidenceScore;
    expect(() => vectorizeRow({ id: 'bad', features: badFeatures })).toThrow(/schema\/order mismatch/);
    const featureInput = Object.fromEntries(ML_FEATURE_NAMES.map((n) => [n, 0]));
    expect(vectorizeFeatures({ ...featureInput, confidenceScore: Number.NaN } as never)[4]).toBe(0);

    let state = 0x5eed1234;
    const random = () => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      return state / 0x1_0000_0000;
    };
    for (let sample = 0; sample < 10_000; sample++) {
      const vector = ML_FEATURE_NAMES.map(() => random());
      const trained = scoreFeatureVector(vector, [...SHADOW_MODEL_ARTIFACT.weights], SHADOW_MODEL_ARTIFACT.bias);
      const runtime = scoreReviewPriorityVector(vector, SHADOW_MODEL_ARTIFACT);
      expect(Math.abs(trained - runtime)).toBeLessThanOrEqual(1e-9);
      expect(priorityForRawScore(trained)).toBe(trained >= 0.62 ? 'elevated' : trained <= 0.38 ? 'standard' : 'uncertain');
    }
  });

  it('scores elevated documents and standard bare images accurately without escalating grades, verdicts, or ranking', () => {
    const signedPdf = makeLead({ id: 'LD-PDF' });
    const bareImage = makeLead({
      id: 'LD-BARE-IMG',
      resourceClass: 'image',
      potential: 'info',
      confidence: 0.8,
      evidence: {
        preview: 'https://cdn.example.com/logo.png' as Masked<string>,
        location: 'https://cdn.example.com/logo.png' as Masked<string>,
      },
      scopeStatus: 'out-of-scope',
      mediaObservation: {
        mediaSpecVersion: '1.0',
        resourceClass: 'image',
        subtype: 'media-resource',
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: 'img.src',
        sanitizedUrl: 'https://cdn.example.com/logo.png',
        identity: 'abcdefabcdefabcdefabcdefabcdefab',
        variantCount: 1,
        evidenceStage: 'classified',
        hadQuery: false,
        sensitiveQueryKeyPresent: false,
        queryRedacted: false,
        signedUrlFamily: 'none',
        evidenceStates: ['observed-in-page', 'declared-reference', 'access-not-checked'],
        scopeStatus: 'out-of-scope',
        documentGeneration: 1,
        routeGeneration: 1,
        observedAt: Date.now(),
        isBareImage: true,
        hasSensitiveContextClue: false,
      },
    });

    const pdfShadow = evaluateLeadReviewPriorityShadow(signedPdf);
    expect(pdfShadow.status).toBe('scored');
    expect(pdfShadow.reviewPriority).toBe('elevated');
    expect(pdfShadow.label).toBe('ML shadow review hint — not a verified exposure');
    expect(pdfShadow.shadowOnly).toBe(true);

    const imgShadow = evaluateLeadReviewPriorityShadow(bareImage);
    expect(imgShadow.status).toBe('scored');
    expect(imgShadow.reviewPriority).toBe('standard');

    // Verify shadow attachment never mutates ranking order, verdicts, or primary header/cookie score
    const verified = rankLeads(applyPassiveVerdicts([bareImage, signedPdf]));
    const shadowed = applyShadowMlToLeads(verified, true);
    expect(shadowed.map((l) => l.id)).toEqual(verified.map((l) => l.id));
    expect(shadowed.map((l) => l.verdict?.securityAssessment)).toEqual(verified.map((l) => l.verdict?.securityAssessment));
    expect(shadowed.map((l) => l.potential)).toEqual(verified.map((l) => l.potential));

    // Kill switch disables shadow scoring cleanly
    const disabledShadow = applyShadowMlToLeads(verified, false);
    expect(disabledShadow.every((l) => l.mlShadowAssessment === undefined)).toBe(true);

    const scoreCheck = computeScore([]);
    expect(scoreCheck.grade).toBe('A');
  });

  it('enforces feature monotonicity constraints in both training and artifact validation plus single-feature sweeps', () => {
    expect(FEATURE_MONOTONICITY).toEqual(ML_FEATURE_MONOTONICITY);

    // Every constrained weight satisfies its declared sign constraint
    for (let i = 0; i < ML_FEATURE_NAMES.length; i++) {
      const name = ML_FEATURE_NAMES[i];
      if (!name) continue;
      const sign = ML_FEATURE_MONOTONICITY[name];
      const w = SHADOW_MODEL_ARTIFACT.weights[i] ?? 0;
      if (sign === 1) expect(w).toBeGreaterThanOrEqual(0);
      if (sign === -1) expect(w).toBeLessThanOrEqual(0);
    }

    // Mutating any constrained feature weight to an invalid sign with a valid SHA-256 fails closed at validation
    for (let i = 0; i < ML_FEATURE_NAMES.length; i++) {
      const name = ML_FEATURE_NAMES[i];
      if (!name) continue;
      const sign = ML_FEATURE_MONOTONICITY[name];
      if (sign === 0) continue;

      const badWeights = [...SHADOW_MODEL_ARTIFACT.weights];
      badWeights[i] = sign === 1 ? -0.5 : 0.5;
      const badPayload = {
        modelVersion: SHADOW_MODEL_ARTIFACT.modelVersion,
        featureSchemaVersion: SHADOW_MODEL_ARTIFACT.featureSchemaVersion,
        corpusVersion: SHADOW_MODEL_ARTIFACT.corpusVersion,
        trainedAt: SHADOW_MODEL_ARTIFACT.trainedAt,
        license: SHADOW_MODEL_ARTIFACT.license,
        scoreCalibration: SHADOW_MODEL_ARTIFACT.scoreCalibration,
        evaluationScope: SHADOW_MODEL_ARTIFACT.evaluationScope,
        featureNames: [...SHADOW_MODEL_ARTIFACT.featureNames],
        weights: badWeights,
        bias: SHADOW_MODEL_ARTIFACT.bias,
        lowThreshold: SHADOW_MODEL_ARTIFACT.lowThreshold,
        highThreshold: SHADOW_MODEL_ARTIFACT.highThreshold,
        syntheticFixtureMetrics: SHADOW_MODEL_ARTIFACT.syntheticFixtureMetrics,
      };
      const badArtifact = {
        ...badPayload,
        artifactSha256: computeArtifactChecksum(badPayload),
      };
      expect(validateModelArtifact(badArtifact)).toEqual({
        valid: false,
        reason: 'monotonicity-violation',
      });
      expect(evaluateLeadReviewPriorityShadow(makeLead(), badArtifact).status).toBe('fallback');
    }

    // Single-feature monotonic sweep on confidenceScore (+1), scope, and bare-image (-1)
    const lowConf = evaluateLeadReviewPriorityShadow(makeLead({ confidence: 0.2 }));
    const highConf = evaluateLeadReviewPriorityShadow(makeLead({ confidence: 0.95 }));
    expect(highConf.score).toBeGreaterThanOrEqual(lowConf.score);

    const inScope = evaluateLeadReviewPriorityShadow(makeLead({ scopeStatus: 'in-scope' }));
    const outScope = evaluateLeadReviewPriorityShadow(makeLead({ scopeStatus: 'out-of-scope' }));
    expect(inScope.score).toBeGreaterThan(outScope.score);

    const docLead = evaluateLeadReviewPriorityShadow(makeLead());
    const baseObs = makeLead().mediaObservation;
    if (!baseObs) throw new Error('Expected base mediaObservation');
    const bareLead = evaluateLeadReviewPriorityShadow(makeLead({
      mediaObservation: {
        ...baseObs,
        isBareImage: true,
        resourceClass: 'image',
      },
      resourceClass: 'image',
    }));
    expect(docLead.score).toBeGreaterThanOrEqual(bareLead.score);
  });

  it('maps abstention thresholds inclusively (0.38/0.62), hits uncertain inside band, and rejects uncalibrated/metadata-tampered 1.2.0 artifacts', () => {
    const zeroWeights = new Array(ML_FEATURE_NAMES.length).fill(0);
    const makeControlledArtifact = (targetScore: number) => {
      const bias = Math.log(targetScore / (1 - targetScore));
      const corePayload = {
        modelVersion: SHADOW_MODEL_ARTIFACT.modelVersion,
        featureSchemaVersion: SHADOW_MODEL_ARTIFACT.featureSchemaVersion,
        corpusVersion: SHADOW_MODEL_ARTIFACT.corpusVersion,
        trainedAt: SHADOW_MODEL_ARTIFACT.trainedAt,
        license: SHADOW_MODEL_ARTIFACT.license,
        scoreCalibration: 'uncalibrated-ranking-score',
        evaluationScope: 'synthetic-fixture-check-only',
        featureNames: [...SHADOW_MODEL_ARTIFACT.featureNames],
        weights: zeroWeights,
        bias,
        lowThreshold: 0.38,
        highThreshold: 0.62,
        syntheticFixtureMetrics: SHADOW_MODEL_ARTIFACT.syntheticFixtureMetrics,
      };
      return {
        ...corePayload,
        artifactSha256: computeArtifactChecksum(corePayload),
      };
    };

    const cases: Array<{ targetScore: number; expectedPriority: 'standard' | 'uncertain' | 'elevated' }> = [
      { targetScore: 0.25, expectedPriority: 'standard' },
      { targetScore: 0.38, expectedPriority: 'standard' }, // inclusive lower boundary
      { targetScore: 0.381, expectedPriority: 'uncertain' }, // just inside abstention band
      { targetScore: 0.5, expectedPriority: 'uncertain' }, // mid-band abstention
      { targetScore: 0.619, expectedPriority: 'uncertain' }, // just below upper boundary
      { targetScore: 0.62, expectedPriority: 'elevated' }, // inclusive upper boundary
      { targetScore: 0.78, expectedPriority: 'elevated' },
    ];

    const probeLead = makeLead({ id: 'LD-BOUNDARY' });
    for (const tc of cases) {
      const art = makeControlledArtifact(tc.targetScore);
      expect(validateModelArtifact(art)).toEqual({ valid: true });
      const res = evaluateLeadReviewPriorityShadow(probeLead, art);
      expect(res.status).toBe('scored');
      expect(res.score).toBe(tc.targetScore);
      expect(res.reviewPriority).toBe(tc.expectedPriority);
      expect(res.reasons).toEqual(['Uncalibrated metadata ranking score']);
      expect(res.shadowOnly).toBe(true);
    }

    // The display rounds this raw score to 0.620; the raw score remains below the threshold.
    const nearHigh = makeControlledArtifact(0.6198);
    expect(evaluateLeadReviewPriorityShadow(probeLead, nearHigh).score).toBe(0.62);
    expect(evaluateLeadReviewPriorityShadow(probeLead, nearHigh).reviewPriority).toBe('uncertain');
    expect(priorityForRawScore(0.62)).toBe('elevated');
    expect(priorityForRawScore(0.619999)).toBe('uncertain');
    expect(priorityForRawScore(0.38)).toBe('standard');
    expect(priorityForRawScore(0.380001)).toBe('uncertain');
    expect(() => priorityForRawScore(Number.NaN)).toThrow(/Invalid score/);
    expect(scoreReviewPriorityVector([], SHADOW_MODEL_ARTIFACT)).toBe(Number.NaN);

    // Reject 1.2.0 artifacts claiming to be calibrated even with recomputed hash
    const claimedCalibrated = {
      modelVersion: SHADOW_MODEL_ARTIFACT.modelVersion,
      featureSchemaVersion: SHADOW_MODEL_ARTIFACT.featureSchemaVersion,
      corpusVersion: SHADOW_MODEL_ARTIFACT.corpusVersion,
      trainedAt: SHADOW_MODEL_ARTIFACT.trainedAt,
      license: SHADOW_MODEL_ARTIFACT.license,
      scoreCalibration: 'isotonic-calibrated',
      evaluationScope: 'synthetic-fixture-check-only',
      featureNames: [...SHADOW_MODEL_ARTIFACT.featureNames],
      weights: zeroWeights,
      bias: 0,
      lowThreshold: 0.38,
      highThreshold: 0.62,
      syntheticFixtureMetrics: SHADOW_MODEL_ARTIFACT.syntheticFixtureMetrics,
    };
    const badMetaRes = validateModelArtifact({
      ...claimedCalibrated,
      artifactSha256: computeArtifactChecksum(claimedCalibrated),
    });
    expect(badMetaRes).toEqual({ valid: false, reason: 'invalid-artifact-metadata' });
  });
});
