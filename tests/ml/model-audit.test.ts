import { expect, it } from 'vitest';
import { auditBundledModel, summarizeDecisions } from '../../scripts/ml/audit-review-model';

it('keeps abstentions and uncertain labels separate from true negatives', () => {
  const result = summarizeDecisions([
    { label: 'high-review', decision: 'uncertain' },
    { label: 'low-review', decision: 'uncertain' },
    { label: 'uncertain', decision: 'elevated' },
    { label: 'uncertain', decision: 'uncertain' },
  ]);
  expect(result.decidedOnly).toEqual({ tp: 0, fp: 0, fn: 0, tn: 0, accuracy: null, falsePositiveRate: null });
  expect(result.elevatedVsRest.precision).toBeNull();
  expect(result.coverage?.rate).toBe(0);
  expect(result.abstainUnknown).toBe(1);
  expect(result.unknown).toBe(2);
  expect(summarizeDecisions([]).coverage).toBeNull();
});

it('counts actual errors in both denominators', () => {
  const result = summarizeDecisions([
    { label: 'high-review', decision: 'standard' },
    { label: 'low-review', decision: 'elevated' },
    { label: 'low-review', decision: 'uncertain' },
  ]);
  expect(result.decidedOnly.falsePositiveRate?.rate).toBe(1);
  expect(result.elevatedVsRest.falsePositiveRate?.rate).toBe(0.5);
  expect(result.decidedOnly.accuracy?.rate).toBe(0);
});

it('audits the installed model and measures split overlap without emitting row data', () => {
  const report = auditBundledModel();
  expect(report.productionAccuracy).toBeNull();
  expect(report.training).toMatchObject({ rows: 38, supervised: 34 });
  expect(report.holdout).toMatchObject({
    matchesAnyTrainRow: 13, distinctVectors: 17,
    all: { labeled: 18, unknown: 2, abstainHigh: 1, abstainLow: 1,
      decidedOnly: { tp: 8, tn: 8, fp: 0, fn: 0, accuracy: { denominator: 16 } },
      correctDecisionsPerLabeledRow: { numerator: 16, denominator: 18 },
    },
    absentFromTrain: { rows: 7 },
  });
  expect(JSON.stringify(report)).not.toMatch(/siteTemplateId|tpl-|caseKey|programGroupKey/);
});
