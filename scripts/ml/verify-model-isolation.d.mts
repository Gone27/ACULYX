import type { Lead } from '../../src/leads/types';

export interface CompatibilityResult {
  status: 'scored' | 'unavailable';
  reasonCode?: 'unsupported_schema' | 'invalid_input' | 'unavailable';
  score?: number;
  deterministicQueueIntact: boolean;
}

export function buildSyntheticNumericBatch(count?: number): number[][];
export function checkModelCompatibility(
  artifact: unknown,
  schemaVersion: string,
  numericVector: unknown,
): CompatibilityResult;
export function runIsolatedModelVerification(sampleLeads?: Lead[], batchCount?: number): {
  artifactSha256: string;
  schemaVersion: string;
  artifactValid: boolean;
  reproducible: boolean;
  maxDrift: number;
  compatibility: {
    validFixture: CompatibilityResult;
    missingField: CompatibilityResult;
    wrongSchema: CompatibilityResult;
    nonFinite: CompatibilityResult;
    badDigest: CompatibilityResult;
  };
  isolationOrderPreserved: boolean;
  batchCount: number;
  disabledMs: number;
  enabledMs: number;
  addedMs: number;
};
