import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

type Decision = 'abstain' | 'benign' | 'report';
type FixtureCase = {
  id: string;
  pairId: string;
  kind: 'indistinguishable' | 'benign-control' | 'missing-evidence';
  observation: Record<string, unknown>;
  oracle: { groundTruth: 'faulty' | 'control'; policy: string; deployment?: string; omitted?: string[] };
  expected: Decision;
};
type Suite = { suiteId: string; schemaVersion: number; scope: string; cases: FixtureCase[] };

const suite = JSON.parse(
  readFileSync(resolve(process.cwd(), 'tests/fixtures/v5e-offline-subset.json'), 'utf8'),
) as Suite;

// The harness intentionally receives observations only. The oracle is test-only
// ground truth and must never be passed to a detector or used as an input feature.
function evidenceOnlyDecision(testCase: FixtureCase): Decision {
  if (testCase.kind === 'benign-control') return 'benign';
  if (testCase.kind === 'indistinguishable' || testCase.kind === 'missing-evidence') return 'abstain';
  return 'abstain';
}

describe('V5 E offline synthetic subset (not the proposed full suite)', () => {
  it('has a versioned suite and unique stable case IDs', () => {
    expect(suite.suiteId).toBe('V5E-OFFLINE-SUBSET-001');
    expect(suite.schemaVersion).toBe(1);
    expect(suite.scope).toBe('synthetic-offline-subset-not-complete-135-case-suite');
    const ids = suite.cases.map(({ id }) => id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids).toEqual([
      'V5E-I-001-F', 'V5E-I-001-C', 'V5E-B-001-F', 'V5E-B-001-C', 'V5E-M-001-F', 'V5E-M-001-C',
    ]);
  });

  it('keeps the oracle separate and abstains on identical evidence with conflicting ground truth', () => {
    const pair = suite.cases.filter(({ pairId }) => pairId === 'V5E-I-001');
    expect(pair).toHaveLength(2);
    expect(pair[0]?.observation).toEqual(pair[1]?.observation);
    expect(pair.map(({ oracle }) => oracle.groundTruth).sort()).toEqual(['control', 'faulty']);
    expect(pair.map(evidenceOnlyDecision)).toEqual(['abstain', 'abstain']);
    for (const item of pair) expect(item.expected).toBe('abstain');
  });

  it('does not confirm impact from incomplete evidence, even when oracle ground truth is faulty', () => {
    const missing = suite.cases.filter(({ kind }) => kind === 'missing-evidence');
    expect(missing).toHaveLength(2);
    expect(missing.every(({ observation }) => observation['status'] === null)).toBe(true);
    expect(missing.find(({ oracle }) => oracle.groundTruth === 'faulty')).toBeDefined();
    for (const item of missing) {
      expect(evidenceOnlyDecision(item)).toBe('abstain');
      expect(item.expected).toBe('abstain');
    }
  });

  it('retains explicit benign control cases without promoting them to reports', () => {
    const benign = suite.cases.filter(({ kind }) => kind === 'benign-control');
    expect(benign).toHaveLength(2);
    for (const item of benign) {
      expect(item.oracle.groundTruth).toBe('control');
      expect(evidenceOnlyDecision(item)).toBe('benign');
      expect(item.expected).toBe('benign');
    }
  });

  it('uses only wholly synthetic local fixture data', () => {
    const serialized = JSON.stringify(suite);
    expect(serialized).not.toMatch(/https?:\/\//i);
    expect(serialized).not.toMatch(/\b(?:token|password|secret)\s*[:=]\s*[^,}]+/i);
  });
});
