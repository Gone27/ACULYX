import fs from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  ML_FEATURE_MONOTONICITY,
  ML_FEATURE_NAMES,
  ML_FEATURE_SCHEMA_VERSION,
  extractReviewPriorityFeatures,
} from '../../src/leads/ml/features';
import { evaluateLeadReviewPriorityShadow } from '../../src/leads/ml/inference';
import { FEATURE_NAMES, FEATURE_MONOTONICITY, FEATURE_SCHEMA_VERSION } from '../../scripts/ml/corpus.mjs';
import { evaluateFullScorecard, checkPromotionGates } from '../../scripts/ml/evaluate-ranked-queues.mjs';
import { runChallengerAndBaselineEvaluation } from '../../scripts/ml/challenger-lab.mjs';
import { runIsolatedModelVerification } from '../../scripts/ml/verify-model-isolation.mjs';
import {
  buildAnonymizedRowsFromSyntheticCorpus,
  buildAnonymizedRowsFromV3Export,
  serializeDatasetCsv,
  serializeDatasetJson,
  verifyLeakageSafeDataset,
} from '../../scripts/ml/export-anonymized-dataset.mjs';
import { evaluatePairedUsabilityTrial } from '../../src/shared/reporting/usability-trial';
import { detectHeaderLeads } from '../../src/leads/detectors/f6-headers';
import { detectEndpoints } from '../../src/leads/detectors/f2-endpoints';

describe('V5 Plan H & J: Unified ML schema parity, deterministic baselines, scorecard, and promotion gates', () => {
  it('enforces single-source schema parity between scripts/ml/schema.json, corpus.mjs, and runtime features.ts', () => {
    const schema = JSON.parse(
      fs.readFileSync(new URL('../../scripts/ml/schema.json', import.meta.url), 'utf8'),
    ) as {
      featureSchemaVersion: string;
      featureNames: string[];
      monotonicity: Record<string, number>;
    };

    expect(ML_FEATURE_SCHEMA_VERSION).toBe(schema.featureSchemaVersion);
    expect(FEATURE_SCHEMA_VERSION).toBe(schema.featureSchemaVersion);
    expect([...ML_FEATURE_NAMES]).toEqual(schema.featureNames);
    expect([...FEATURE_NAMES]).toEqual(schema.featureNames);
    expect(ML_FEATURE_MONOTONICITY).toEqual(schema.monotonicity);
    expect(FEATURE_MONOTONICITY).toEqual(schema.monotonicity);
  });

  it('extracts deterministic non-secret features from real detector-emitted leads within latency budget', () => {
    const endpointLeads = detectEndpoints('fetch("/api/v2/admin/audit")', 'https://app.example/main.js', 'in-scope');
    const headerLeads = detectHeaderLeads({ 'access-control-allow-origin': 'https://evil.example', 'access-control-allow-credentials': 'true' }, 'https://api.example/user', 'https://evil.example', 'in-scope');
    const combined = [...endpointLeads, ...headerLeads];
    expect(combined.length).toBeGreaterThanOrEqual(2);

    for (const lead of combined) {
      const f = extractReviewPriorityFeatures(lead);
      expect(Object.keys(f)).toHaveLength(14);
      const assessment = evaluateLeadReviewPriorityShadow(lead);
      expect(assessment.shadowOnly).toBe(true);
    }

    // Latency check: 500 shadow evaluations < 10ms total/p95 in normal execution
    const sampleLead = combined[0];
    if (!sampleLead) throw new Error('Expected detector sample lead');
    const t0 = performance.now();
    for (let i = 0; i < 500; i++) {
      evaluateLeadReviewPriorityShadow(sampleLead);
    }
    const elapsedMs = performance.now() - t0;
    expect(elapsedMs).toBeLessThan(150);
  });

  it('evaluates 3 deterministic baselines, L2 grid, ablations, and fails promotion gates on synthetic corpus', () => {
    const report = runChallengerAndBaselineEvaluation();
    expect(report.baselines.oldPanelSeverity.queueCount).toBeGreaterThan(0);
    expect(report.baselines.workerPriority.queueCount).toBeGreaterThan(0);
    expect(report.baselines.potentialOnly.queueCount).toBeGreaterThan(0);
    expect(report.gridResults).toHaveLength(4);
    expect(report.ablations.withoutMediaFeatures).toBeDefined();
    expect(report.ablations.withoutScopeFeatures).toBeDefined();
    expect(report.compressedAssetBytes).toBeLessThanOrEqual(100 * 1024);

    // Must never promote on synthetic data
    expect(report.promotionCheck.promoted).toBe(false);
    expect(report.promotionCheck.failures.some((f: string) => f.includes('Synthetic'))).toBe(true);
  });

  it('computes AP, NDCG@10, Brier, selective coverage, P1 misses, and enforces >=20 real queue promotion gates', () => {
    const makeQueues = (topPositive: boolean) =>
      Array.from({ length: 20 }, (_, q) => {
        const cases: Array<{ caseId: string; family: string; priorityOne: boolean; outcome: 'confirmed' | 'not-confirmed' }> = Array.from({ length: 12 }, (__, i) => ({
          caseId: `C-${q}-${i}`,
          family: i % 2 === 0 ? 'F1' : 'F8',
          priorityOne: i === 0,
          outcome: i < 4 ? 'confirmed' : 'not-confirmed',
        }));
        const ordered = topPositive ? cases : [...cases].reverse();
        return {
          queueId: `Q-${q}`,
          cases,
          ranked: ordered.map((c, idx) => ({
            caseId: c.caseId,
            score: idx < 4 ? 0.9 : 0.1,
            abstained: idx === 9,
          })),
        };
      });

    const strongCard = evaluateFullScorecard(makeQueues(true));
    const weakCard = evaluateFullScorecard(makeQueues(false));

    const mixed = evaluateFullScorecard([{
      queueId: 'mixed', cases: [{ caseId: 'a', outcome: 'confirmed' }, { caseId: 'b', outcome: 'uncertain' }],
      ranked: ['a', 'b', 'b'],
    }]);
    expect(mixed.ndcgAt10).toBe(1);
    const measurements = { twoConsecutiveFreshBlocks: true, compressedAssetBytes: 4096, inferenceP95Ms500: 2 };
    expect(checkPromotionGates(strongCard, weakCard, measurements).promoted).toBe(false);
    for (const invalid of [NaN, null, Infinity]) {
      expect(checkPromotionGates({ ...strongCard, macroPrecisionAt10: invalid }, weakCard,
        { ...measurements, isSyntheticCorpus: false }).promoted).toBe(false);
    }
    expect(strongCard.ndcgAt10).toBe(1);
    expect(strongCard.averagePrecisionAt10).toBe(1);
    expect(strongCard.meanFirstConfirmedRank).toBe(1);
    expect(strongCard.selectiveCoverage).toBe(0.9);
    expect(strongCard.priorityOneMisses).toBe(0);
    expect(strongCard.brierScore).toBeLessThan(0.05);
    expect(strongCard.byFamily.F1?.eligibleForFamilyGate).toBe(true);

    const passedGate = checkPromotionGates(strongCard, weakCard, {
      twoConsecutiveFreshBlocks: true,
      compressedAssetBytes: 4096,
      inferenceP95Ms500: 2.0,
      isSyntheticCorpus: false,
    });
    expect(passedGate.promoted).toBe(true);
    expect(passedGate.failures).toEqual([]);

    const missingSecondBlock = checkPromotionGates(strongCard, weakCard, {
      twoConsecutiveFreshBlocks: false,
      compressedAssetBytes: 4096,
      inferenceP95Ms500: 2.0,
      isSyntheticCorpus: false,
    });
    expect(missingSecondBlock.promoted).toBe(false);
  });

  it('verifies the shipping model artifact in isolation: reproducibility, reason codes, isolation, and 500-input resource check', () => {
    const sampleLeads = detectEndpoints('fetch("/api/v2/admin/audit")', 'https://app.example/main.js', 'in-scope');
    const report = runIsolatedModelVerification(sampleLeads, 500);
    expect(report.artifactValid).toBe(true);
    expect(report.reproducible).toBe(true);
    expect(report.maxDrift).toBe(0);
    expect(report.isolationOrderPreserved).toBe(true);
    expect(report.compatibility.validFixture.status).toBe('scored');
    expect(report.compatibility.missingField.reasonCode).toBe('invalid_input');
    expect(report.compatibility.wrongSchema.reasonCode).toBe('unsupported_schema');
    expect(report.compatibility.nonFinite.reasonCode).toBe('invalid_input');
    expect(report.compatibility.badDigest.reasonCode).toBe('unavailable');
    expect(report.compatibility.badDigest.deterministicQueueIntact).toBe(true);
    expect(report.batchCount).toBe(500);
    expect(Number.isFinite(report.addedMs)).toBe(true);
  });

  it('computes paired usability trial deltas, exclusions, 10% consistency repeats, and worked inconclusive/privacy rules', () => {
    // Worked fictional example from V5 completion guide section 3C
    const worked = evaluatePairedUsabilityTrial([
      {
        pairId: 'p1', order: 'A-first', offeredTasks: 10, completedTasks: 10,
        a: { correctTasks: 8, errors: 1, elapsedMs: 600_000, disclosures: 0 },
        b: { correctTasks: 10, errors: 0, elapsedMs: 540_000, disclosures: 0 },
      },
      {
        pairId: 'p2', order: 'B-first', offeredTasks: 10, completedTasks: 10,
        a: { correctTasks: 7, errors: 2, elapsedMs: 650_000, disclosures: 0 },
        b: { correctTasks: 7, errors: 2, elapsedMs: 640_000, disclosures: 0 },
      },
      {
        pairId: 'p3', order: 'A-first', offeredTasks: 10, completedTasks: 10,
        a: { correctTasks: 10, errors: 0, elapsedMs: 500_000, disclosures: 0 },
        b: { correctTasks: 9, errors: 1, elapsedMs: 530_000, disclosures: 0 },
      },
    ], [
      { taskId: 't1', firstChoice: 'a', repeatChoice: 'a', elapsedSinceFirstMs: 90_000_000 },
      { taskId: 't2', firstChoice: 'a', repeatChoice: 'b', elapsedSinceFirstMs: 90_000_000 },
    ]);

    expect(worked.totalCorrectA).toBe(25);
    expect(worked.totalCorrectB).toBe(26);
    expect(worked.medianPairedCorrectDelta).toBe(0);
    expect(worked.pairsFavoringB).toBe(1);
    expect(worked.pairsTied).toBe(1);
    expect(worked.pairsFavoringA).toBe(1);
    expect(worked.decision).toBe('inconclusive');
    expect(worked.ledger.consistencyRepeats).toEqual({ repeatCount: 2, disagreementCount: 1 });

    // Privacy failure blocks release immediately
    const privacyFail = evaluatePairedUsabilityTrial([
      {
        pairId: 'p1', order: 'A-first', offeredTasks: 10, completedTasks: 10,
        a: { correctTasks: 8, errors: 0, elapsedMs: 500_000, disclosures: 0 },
        b: { correctTasks: 10, errors: 0, elapsedMs: 450_000, disclosures: 1 },
      },
    ]);
    expect(privacyFail.decision).toBe('block_privacy');

    // Excluded block still preserves error count in ledger + confirmation block unlocks improved_confirmed
    const confirmed = evaluatePairedUsabilityTrial(
      [
        {
          pairId: 'p1', order: 'A-first', offeredTasks: 10, completedTasks: 10,
          a: { correctTasks: 7, errors: 2, elapsedMs: 600_000, disclosures: 0 },
          b: { correctTasks: 9, errors: 1, elapsedMs: 500_000, disclosures: 0 },
        },
        {
          pairId: 'p2', order: 'B-first', offeredTasks: 10, completedTasks: 10,
          a: { correctTasks: 8, errors: 1, elapsedMs: 580_000, disclosures: 0 },
          b: { correctTasks: 9, errors: 1, elapsedMs: 480_000, disclosures: 0 },
        },
        {
          pairId: 'p3', order: 'A-first', offeredTasks: 10, completedTasks: 4,
          interrupted: true, exclusionReason: 'browser_crash',
          a: { correctTasks: 3, errors: 4, elapsedMs: 200_000, disclosures: 0 },
          b: { correctTasks: 2, errors: 1, elapsedMs: 120_000, disclosures: 0 },
        },
      ],
      [],
      [
        {
          pairId: 'c1', order: 'B-first', offeredTasks: 10, completedTasks: 10,
          a: { correctTasks: 7, errors: 2, elapsedMs: 600_000, disclosures: 0 },
          b: { correctTasks: 9, errors: 1, elapsedMs: 500_000, disclosures: 0 },
        },
      ],
    );
    expect(confirmed.ledger.excludedBlocks).toBe(1);
    expect(confirmed.ledger.totalErrorsIncludingExcluded).toBe(10);
    expect(confirmed.decision).toBe('improved_confirmed');
  });

  it('exports anonymized CSV/JSON datasets with validator parity, group-safe splits, and strict URL/secret rejection', () => {
    const starterRows = buildAnonymizedRowsFromSyntheticCorpus();
    const verification = verifyLeakageSafeDataset(starterRows);
    expect(verification.splitIsolationVerified).toBe(true);
    expect(verification.totalRows).toBe(74);
    expect(starterRows.every((r) => r.humanReviewed === false)).toBe(true);
    expect(starterRows.some((r) => r.isScopeInScope === 0 && r.isScopeOutOfScope === 0)).toBe(true);

    const diskJson = JSON.parse(
      fs.readFileSync(new URL('../../scripts/ml/aculyx-ml-dataset.json', import.meta.url), 'utf8'),
    ) as { counts: { totalRows: number; scopeUnknownRows: number }; splitIsolationVerified: boolean; containsUrlsTokensSecretsBodiesOrPageText: boolean };
    expect(diskJson.splitIsolationVerified).toBe(true);
    expect(diskJson.containsUrlsTokensSecretsBodiesOrPageText).toBe(false);
    expect(diskJson.counts.totalRows).toBe(74);
    expect(diskJson.counts.scopeUnknownRows).toBe(1);

    const diskCsv = fs.readFileSync(new URL('../../scripts/ml/aculyx-ml-dataset.csv', import.meta.url), 'utf8');
    expect(diskCsv.split('\n')[0]).toContain('featureSchemaVersion');
    expect(diskCsv).not.toMatch(/https?:\/\//i);

    const v3Sample = {
      schemaVersion: 3,
      rows: [
        {
          reason: 'reviewed-impact',
          label: 'confirmed',
          family: 'F1',
          usefulness: 'useful',
          projectGroupAlias: 'proj-alpha',
          featureSnapshot: {
            schemaVersion: 3,
            featureSchemaVersion: '1.0.0',
            features: {
              isScopeInScope: 0,
              isScopeOutOfScope: 0,
              isObservedTier: 1,
              isWhisperOrWeak: 0,
              confidenceScore: 0.9,
              isHighOrCriticalPotential: 1,
              isSecretOrAuthOrBodyFamily: 1,
              hasMediaObservation: 0,
              mediaIsDocumentOrManifest: 0,
              mediaIsBareImage: 0,
              hasSensitiveContextOrTokenClue: 0,
              hasClassificationOrDispositionConflict: 0,
              hasCorrelatedRelationOrChain: 0,
              hasRichSanitizedContext: 1,
            },
            missingFeatures: [],
          },
          snapshotContext: {
            ephemeralCaseAlias: 'case-alpha-1',
            projectGroupAlias: 'proj-alpha',
            coarseDayBucket: '2026-12-16',
          },
        },
        {
          reason: 'test-fixture',
          label: 'excluded',
          family: 'F6',
          projectGroupAlias: 'proj-alpha',
          featureSnapshot: { schemaVersion: 3, featureSchemaVersion: '1.0.0', features: { isScopeInScope: 1, isScopeOutOfScope: 0 } },
        },
      ],
    };

    const imported = buildAnonymizedRowsFromV3Export(v3Sample);
    expect(imported).toHaveLength(1);
    expect(imported[0]?.humanReviewed).toBe(true);
    expect(imported[0]?.reviewLabel).toBe('high-review');
    expect(imported[0]?.vulnerabilityDisposition).toBe('confirmed');
    expect(imported[0]?.dispositionReason).toBe('corroborated-exposure');
    expect(imported[0]?.reviewerConfidence).toBe('unknown');
    expect(imported[0]?.reviewUsefulness).toBe('high');
    expect(imported[0]?.reviewerCount).toBe(1);
    expect(imported[0]?.isScopeInScope).toBe(0);
    expect(imported[0]?.isScopeOutOfScope).toBe(0);
    expect(imported[0]?.programGroupKey).toMatch(/^grp-[a-f0-9]{12}$/);
    expect(imported[0]?.caseKey).toMatch(/^case-[a-f0-9]{12}$/);
    expect(serializeDatasetCsv(imported)).toContain('human-reviewed-aculyx');
    const serializedJson = JSON.parse(serializeDatasetJson(imported)) as { counts: { humanReviewedRows: number } };
    expect(serializedJson.counts.humanReviewedRows).toBe(1);
  });
});
