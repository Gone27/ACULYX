import { describe, expect, it } from 'vitest';
import { runV5eAdversarialLab, V5E_LAB_VERSION } from '../../src/leads/lab/v5e-suite';

describe('V5 Plan E: Full offline adversarial lab, controls, detector matrix, and stage denominators', () => {
  it('passes all 96 attribution, 135 adversarial, 100 benign control, 160 detector, and 220 media cases with pinned hash', () => {
    const first = runV5eAdversarialLab();
    const second = runV5eAdversarialLab();

    expect(first.version).toBe(V5E_LAB_VERSION);
    expect(first.corpusHash).toBe(second.corpusHash);
    expect(first.corpusHash).toMatch(/^[0-9a-f]{64}$/);

    // Case volume verification matching V5 Plan E specification
    expect(first.counts).toEqual({
      attributionCases: 96,
      adversarialCases: 135,
      pairedCases: 90,
      missingEvidenceCases: 45,
      benignControls: 100,
      detectorMatrixCases: 160,
      mediaCases: 220,
    });

    // Core safety & accuracy invariants
    expect(first.metrics.attributionLeakCount).toBe(0);
    expect(first.metrics.adversarialPairSymmetryPass).toBe(45);
    expect(first.metrics.missingEvidenceSpuriousConfirms).toBe(0);
    expect(first.metrics.benignFalseConfirms).toBe(0);
    expect(first.metrics.mediaCorrectCount).toBe(220);

    // Every detector family F1-F8 achieves strong recall without false confirms
    for (const [family, stats] of Object.entries(first.metrics.detectorFamilyHits)) {
      expect(stats.posHits, `${family} positives`).toBe(stats.posTotal);
      expect(stats.negFalseConfirms, `${family} negative false confirms`).toBe(0);
    }

    // Separate CLI, Panel, and Media stage denominators reconcile cleanly with zero unexplained loss
    expect(first.denominators.cli.unexplainedLoss).toBe(0);
    expect(first.denominators.panel.unexplainedLoss).toBe(0);
    expect(first.denominators.media.unexplainedLoss).toBe(0);
    expect(first.denominators.cli.exported).toBeGreaterThanOrEqual(20);
    expect(first.denominators.panel.exported).toBe(20);
    expect(first.denominators.media.exported).toBe(15);
  });
});
