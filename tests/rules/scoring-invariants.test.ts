import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { computeScore } from '../../src/rules/scoring';
import { GRADE_THRESHOLDS, SCORE_VERSION } from '../../src/shared/constants';
import weights from '../../src/rules/weights.json';
import type { Finding, Grade } from '../../src/shared/types';

const PROJECT_ROOT = path.resolve(__dirname, '../..');

function makeFinding(
  ruleId: string,
  overrides: Partial<Finding> = {},
): Finding {
  return {
    ruleId,
    category: 'header',
    severity: 'medium',
    title: `Finding ${ruleId}`,
    impact: 'Test impact',
    evidence: 'test evidence',
    recommendation: 'Test recommendation',
    reference: 'https://example.com',
    ...overrides,
  };
}

function collectRuleTsFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectRuleTsFiles(full));
    } else if (entry.isFile() && entry.name.endsWith('.ts')) {
      results.push(full);
    }
  }
  return results;
}

describe('P1 Scoring Invariants & Weight Registry Coverage', () => {
  it('matches SCORE_VERSION with weights.json version (1.8.0)', () => {
    expect(SCORE_VERSION).toBe('1.8.0');
    expect(weights.version).toBe(SCORE_VERSION);
  });

  it('registers every ruleId emitted in src/rules/**/*.ts inside weights.json', () => {
    const ruleFiles = collectRuleTsFiles(path.join(PROJECT_ROOT, 'src/rules'));
    const emittedIds = new Set<string>();
    const ruleIdPattern = /ruleId:\s*'([A-Z0-9-]+)'/g;

    for (const file of ruleFiles) {
      const content = fs.readFileSync(file, 'utf8');
      for (const match of content.matchAll(ruleIdPattern)) {
        if (match[1] !== undefined && match[1].length > 0) emittedIds.add(match[1]);
      }
    }

    const registeredRules = new Set<string>([
      ...Object.keys(weights.rules),
      ...Object.keys(weights.qualityRules),
    ]);

    const missing = [...emittedIds].filter((id) => !registeredRules.has(id)).sort();
    expect(missing).toEqual([]);
  });

  it('computes exact grade boundaries across A, B, C, D, and F', () => {
    // Score starts at 100 and deducts integer weights
    const boundaryScores: Array<{ score: number; expectedGrade: Grade }> = [
      { score: 100, expectedGrade: 'A' },
      { score: 91, expectedGrade: 'A' },
      { score: 90, expectedGrade: 'A' },
      { score: 89, expectedGrade: 'B' },
      { score: 71, expectedGrade: 'B' },
      { score: 70, expectedGrade: 'B' },
      { score: 69, expectedGrade: 'C' },
      { score: 51, expectedGrade: 'C' },
      { score: 50, expectedGrade: 'C' },
      { score: 49, expectedGrade: 'D' },
      { score: 31, expectedGrade: 'D' },
      { score: 30, expectedGrade: 'D' },
      { score: 29, expectedGrade: 'F' },
      { score: 1, expectedGrade: 'F' },
      { score: 0, expectedGrade: 'F' },
    ];

    expect(GRADE_THRESHOLDS).toEqual([
      { min: 90, grade: 'A' },
      { min: 70, grade: 'B' },
      { min: 50, grade: 'C' },
      { min: 30, grade: 'D' },
      { min: 0, grade: 'F' },
    ]);

    const directGradeFor = (targetDeduction: number): { score: number; grade: Grade } => {
      const findings: Finding[] = [];
      if (targetDeduction === 10) {
        findings.push(makeFinding('COOK-001', { category: 'cookie' })); // 10 -> 90 (A)
      }
      if (targetDeduction === 11) {
        findings.push(makeFinding('REF-001', { category: 'header' })); // 5
        findings.push(makeFinding('LEAK-001', { category: 'header' })); // 3
        findings.push(makeFinding('CSP-007', { category: 'header' })); // 3 -> 11 -> 89 (B)
      }
      if (targetDeduction === 30) {
        findings.push(makeFinding('HSTS-001', { category: 'transport' })); // 20
        findings.push(makeFinding('CSP-003', { category: 'header' })); // 10 -> 30 -> 70 (B)
      }
      if (targetDeduction === 31) {
        findings.push(makeFinding('HSTS-001', { category: 'transport' })); // 20
        findings.push(makeFinding('XCTO-001', { category: 'header' })); // 8
        findings.push(makeFinding('LEAK-001', { category: 'header' })); // 3 -> 31 -> 69 (C)
      }
      if (targetDeduction === 50) {
        findings.push(makeFinding('HSTS-001', { category: 'transport' })); // 20
        findings.push(makeFinding('CSP-001', { category: 'header' })); // 20
        findings.push(makeFinding('CSP-003', { category: 'header' })); // 10 -> 50 -> 50 (C)
      }
      if (targetDeduction === 51) {
        findings.push(makeFinding('HSTS-001', { category: 'transport' })); // 20
        findings.push(makeFinding('CSP-001', { category: 'header' })); // 20
        findings.push(makeFinding('XCTO-001', { category: 'header' })); // 8
        findings.push(makeFinding('LEAK-001', { category: 'header' })); // 3 -> 51 -> 49 (D)
      }
      if (targetDeduction === 70) {
        findings.push(makeFinding('HSTS-001', { category: 'transport' })); // 20 (transport)
        findings.push(makeFinding('CSP-001', { category: 'header' })); // 20
        findings.push(makeFinding('CSP-002', { category: 'header' })); // 15
        findings.push(makeFinding('CSP-003', { category: 'header' })); // 10
        findings.push(makeFinding('REF-001', { category: 'header' })); // 5 (header=50) -> 70 -> 30 (D)
      }
      if (targetDeduction === 71) {
        findings.push(makeFinding('HSTS-001', { category: 'transport' })); // 20 (transport)
        findings.push(makeFinding('CSP-001', { category: 'header' })); // 20
        findings.push(makeFinding('CSP-002', { category: 'header' })); // 15
        findings.push(makeFinding('XCTO-001', { category: 'header' })); // 8
        findings.push(makeFinding('CACHE-001', { category: 'header' })); // 5
        findings.push(makeFinding('LEAK-001', { category: 'header' })); // 3 (header=51) -> 71 -> 29 (F)
      }
      const res = computeScore(findings);
      return { score: res.score, grade: res.grade };
    };

    expect(computeScore([])).toMatchObject({ score: 100, grade: 'A' });
    expect(directGradeFor(10)).toEqual({ score: 90, grade: 'A' });
    expect(directGradeFor(11)).toEqual({ score: 89, grade: 'B' });
    expect(directGradeFor(30)).toEqual({ score: 70, grade: 'B' });
    expect(directGradeFor(31)).toEqual({ score: 69, grade: 'C' });
    expect(directGradeFor(50)).toEqual({ score: 50, grade: 'C' });
    expect(directGradeFor(51)).toEqual({ score: 49, grade: 'D' });
    expect(directGradeFor(70)).toEqual({ score: 30, grade: 'D' });
    expect(directGradeFor(71)).toEqual({ score: 29, grade: 'F' });

    // Sanity check boundaryScores list ordering matches GRADE_THRESHOLDS
    for (const item of boundaryScores) {
      const matched = GRADE_THRESHOLDS.find((t) => item.score >= t.min);
      expect(matched?.grade).toBe(item.expectedGrade);
    }
  });

  it('clamps extreme multi-category deductions at 0 and keeps empty/pass at 100', () => {
    const maxed = computeScore([
      makeFinding('COOK-001', { category: 'cookie' }),
      makeFinding('COOK-002', { category: 'cookie' }),
      makeFinding('COOK-003', { category: 'cookie' }),
      makeFinding('COOK-005', { category: 'cookie' }),
      makeFinding('HSTS-001', { category: 'transport' }),
      makeFinding('HSTS-002', { category: 'transport' }),
      makeFinding('CSP-001', { category: 'header' }),
      makeFinding('CSP-002', { category: 'header' }),
      makeFinding('CSP-003', { category: 'header' }),
      makeFinding('XCTO-001', { category: 'header' }),
      makeFinding('XFO-001', { category: 'header' }),
      makeFinding('CACHE-001', { category: 'header' }),
      makeFinding('SUB-003', { category: 'cors' }),
      makeFinding('CORS-001', { category: 'cors' }),
      makeFinding('CORS-002', { category: 'cors' }),
    ]);
    // Max category caps sum: cookie(25) + transport(25) + header(55) + cors(20) = 125 -> clamped to 0
    expect(maxed.score).toBe(0);
    expect(maxed.grade).toBe('F');
    expect(computeScore([makeFinding('CSP-001', { outcome: 'pass' })]).score).toBe(100);
  });

  it('enforces exact category caps (cookie 25, transport 25, header 55, cors 20) independently', () => {
    // Cookie cap = 25 (COOK-001=10 + COOK-003=10 + COOK-005=10 = 30 raw -> capped at 25 -> score 75)
    const cookieCapped = computeScore([
      makeFinding('COOK-001', { category: 'cookie' }),
      makeFinding('COOK-003', { category: 'cookie' }),
      makeFinding('COOK-005', { category: 'cookie' }),
    ]);
    expect(cookieCapped.score).toBe(75);
    expect(100 - cookieCapped.score).toBe(25);

    // Transport cap = 25 (HSTS-001=20 + HSTS-002=5 + HSTS-003=3 = 28 -> capped at 25 -> score 75)
    const transportCapped = computeScore([
      makeFinding('HSTS-001', { category: 'transport' }),
      makeFinding('HSTS-002', { category: 'transport' }),
      makeFinding('HSTS-003', { category: 'transport' }),
    ]);
    expect(transportCapped.score).toBe(75);
    expect(100 - transportCapped.score).toBe(25);

    // Header cap = 55 (20+15+10+10+8 = 63 -> capped at 55 -> score 45)
    const headerCapped = computeScore([
      makeFinding('CSP-001', { category: 'header' }),
      makeFinding('CSP-002', { category: 'header' }),
      makeFinding('CSP-002E', { category: 'header' }), // 10
      makeFinding('CSP-003', { category: 'header' }), // 10
      makeFinding('XCTO-001', { category: 'header' }), // 8
    ]);
    expect(headerCapped.score).toBe(45);
    expect(100 - headerCapped.score).toBe(55);

    // CORS cap = 20 (SUB-003=12 + CORS-001=6 + CORS-002=2 + SUB-003H=3 = 23 -> capped at 20 -> score 80)
    const corsCapped = computeScore([
      makeFinding('SUB-003', { category: 'cors' }),
      makeFinding('CORS-001', { category: 'cors' }),
      makeFinding('CORS-002', { category: 'cors' }),
      makeFinding('SUB-003H', { category: 'cors' }),
    ]);
    expect(corsCapped.score).toBe(80);
    expect(100 - corsCapped.score).toBe(20);
  });

  it('is order-independent across arbitrary permutations and under cap saturation', () => {
    const a = makeFinding('CSP-001', { category: 'header' });
    const b = makeFinding('XCTO-001', { category: 'header' });
    const c = makeFinding('CORS-001', { category: 'cors' });
    const d = makeFinding('COOK-001', { category: 'cookie' });
    const e = makeFinding('COOK-001', { category: 'cookie' });
    const f = makeFinding('CACHE-001', { category: 'header', outcome: 'partial-coverage', scoreEligible: true });

    const r1 = computeScore([a, b, c, d, e, f], true);
    const r2 = computeScore([f, e, c, a, d, b], true);
    const r3 = computeScore([d, c, f, b, e, a], true);

    expect(r1.score).toBe(r2.score);
    expect(r1.score).toBe(r3.score);
    expect(r1.grade).toBe(r2.grade);
    expect(r1.breakdown.map((x) => x.ruleId).sort()).toEqual(r2.breakdown.map((x) => x.ruleId).sort());
    expect(r1.breakdown.map((x) => x.ruleId).sort()).toEqual(r3.breakdown.map((x) => x.ruleId).sort());
  });

  it('applies bounded repeat scaling (min(round(base * 1.25), base + 5)) and treats unknown ruleIds as 0', () => {
    // COOK-001 base=10: 1 -> 10 (score 90); 2+ -> min(round(12.5), 15) = 13 (score 87)
    const one = computeScore([makeFinding('COOK-001', { category: 'cookie' })]);
    const two = computeScore([
      makeFinding('COOK-001', { category: 'cookie' }),
      makeFinding('COOK-001', { category: 'cookie' }),
    ]);
    const three = computeScore([
      makeFinding('COOK-001', { category: 'cookie' }),
      makeFinding('COOK-001', { category: 'cookie' }),
      makeFinding('COOK-001', { category: 'cookie' }),
    ]);
    expect(one.score).toBe(90);
    expect(two.score).toBe(87);
    expect(three.score).toBe(87);

    // CSP-001 base=20: 2+ -> min(round(25), 25) = 25 (score 75)
    const twoCsp = computeScore([
      makeFinding('CSP-001', { category: 'header' }),
      makeFinding('CSP-001', { category: 'header' }),
    ]);
    expect(twoCsp.score).toBe(75);

    const unknown = computeScore([makeFinding('UNKNOWN-RULE-999', { category: 'header' })]);
    expect(unknown.score).toBe(100);
    expect(unknown.grade).toBe('A');
    expect(unknown.breakdown).toHaveLength(1);
    expect(unknown.breakdown[0]?.appliedPenalty).toBe(0);
  });

  it('tracks optional qualityRules in qualityScore (capped at 50) without altering primary score', () => {
    const qualityFindings: Finding[] = [
      makeFinding('COOP-001'), // 4
      makeFinding('COEP-001'), // 4
      makeFinding('CORP-001'), // 4
      makeFinding('PP-001'), // 4
      makeFinding('REP-001'), // 4
      makeFinding('DUP-001'), // 2
      makeFinding('DUP-001'), // 1
      makeFinding('COOP-001'), // 2
      makeFinding('COEP-001'), // 2
      makeFinding('CORP-001'), // 2
    ];

    const res = computeScore(qualityFindings);
    expect(res.score).toBe(100);
    expect(res.grade).toBe('A');
    expect(res.qualityScore).toBeLessThan(100);
    expect(res.qualityGrade).not.toBe('A');

    // Quality deduction cap is 50 -> minimum qualityScore is 50
    const heavyQuality: Finding[] = [];
    for (let i = 0; i < 30; i += 1) {
      heavyQuality.push(
        makeFinding('COOP-001'),
        makeFinding('COEP-001'),
        makeFinding('CORP-001'),
        makeFinding('PP-001'),
        makeFinding('REP-001'),
        makeFinding('MIXED-001'),
      );
    }
    const cappedQuality = computeScore(heavyQuality);
    expect(cappedQuality.score).toBe(100);
    expect(cappedQuality.qualityScore).toBeGreaterThanOrEqual(50);
  });

  it('assigns non-zero weights to all newly registered security-impacting CSP rules', () => {
    const expectedNonZero = ['CSP-002A', 'CSP-002E', 'CSP-004B', 'CSP-004E', 'CSP-004H', 'CSP-005W'];
    for (const ruleId of expectedNonZero) {
      const res = computeScore([makeFinding(ruleId, { category: 'header' })]);
      expect(res.score).toBeLessThan(100);
      expect(res.breakdown[0]?.appliedPenalty).toBeGreaterThan(0);
    }
  });
});
