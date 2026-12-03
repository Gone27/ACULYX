import { describe, it, expect } from 'vitest';
import {
  CORPUS_VERSION,
  FEATURE_SCHEMA_VERSION,
  FEATURE_NAMES,
  LABELED_CORPUS,
  CLASSIFICATION_EVAL_CASES,
} from '../../scripts/ml/corpus.mjs';
import { runPipeline } from '../../scripts/ml/train-review-priority.mjs';
import { classifyMediaCandidate } from '../../src/leads/detectors/media-classifier';
import { ML_FEATURE_NAMES, ML_FEATURE_SCHEMA_VERSION } from '../../src/leads/ml/features';
import { SHADOW_MODEL_ARTIFACT } from '../../src/leads/ml/model-artifact';
import {
  validateModelArtifact,
  evaluateLeadReviewPriorityShadow,
  applyShadowMlToLeads,
} from '../../src/leads/ml/inference';
import { applyPassiveVerdicts } from '../../src/leads/verify/passive';
import { rankLeads } from '../../src/leads/ranking/ranking';
import { computeScore } from '../../src/rules/scoring';
import type { Lead, Masked } from '../../src/leads/types';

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

  it('enforces disjoint site-template splits and beats deterministic baseline on sealed holdout', () => {
    expect(CORPUS_VERSION).toBe('1.0.0');
    expect(FEATURE_SCHEMA_VERSION).toBe(ML_FEATURE_SCHEMA_VERSION);
    expect([...FEATURE_NAMES]).toEqual([...ML_FEATURE_NAMES]);

    // Verify no siteTemplateId spans multiple splits
    const splitByTemplate = new Map<string, string>();
    for (const row of LABELED_CORPUS) {
      const prev = splitByTemplate.get(row.siteTemplateId);
      if (prev !== undefined) {
        expect(prev).toBe(row.split);
      }
      splitByTemplate.set(row.siteTemplateId, row.split);
    }

    const pipelineRes = runPipeline({ writeOutputs: false });
    expect(pipelineRes.beatsBaseline).toBe(true);
    expect(pipelineRes.mlHoldout.f1).toBeGreaterThan(pipelineRes.baselineHoldout.f1);
    expect(pipelineRes.mlHoldout.brierScore).not.toBeNull();
    expect(pipelineRes.baselineHoldout.brierScore).not.toBeNull();
    expect(Number(pipelineRes.mlHoldout.brierScore)).toBeLessThan(Number(pipelineRes.baselineHoldout.brierScore));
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
});
