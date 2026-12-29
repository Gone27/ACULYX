/**
 * Exports anonymized ACULYX lead-priority feature rows and labels to CSV and JSON
 * compatible with `scripts/ml/validate-review-dataset.py` (`featureSchemaVersion: "1.0.0"`),
 * with keys local to one export. Browser aliases rotate between previews.
 * Run npm run dataset:prepare for multiple files and stable external grouping.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LABELED_CORPUS } from './corpus.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_OUT_JSON = path.join(__dirname, 'aculyx-ml-dataset.json');
const DEFAULT_OUT_CSV = path.join(__dirname, 'aculyx-ml-dataset.csv');

export const EXPORT_FEATURE_NAMES = [
  'isScopeInScope',
  'isScopeOutOfScope',
  'isObservedTier',
  'isWhisperOrWeak',
  'confidenceScore',
  'isHighOrCriticalPotential',
  'isSecretOrAuthOrBodyFamily',
  'hasMediaObservation',
  'mediaIsDocumentOrManifest',
  'mediaIsBareImage',
  'hasSensitiveContextOrTokenClue',
  'hasClassificationOrDispositionConflict',
  'hasCorrelatedRelationOrChain',
  'hasRichSanitizedContext',
];

const CSV_COLUMNS = [
  'caseKey',
  'programGroupKey',
  'featureSchemaVersion',
  'split',
  'reviewLabel',
  'vulnerabilityDisposition',
  'dispositionReason',
  'reviewerConfidence',
  'reviewerCount',
  'humanReviewed',
  'corpusOrigin',
  'family',
  'coarseDayBucket',
  'reviewUsefulness',
  ...EXPORT_FEATURE_NAMES,
];

const UNSAFE_TEXT_PATTERN = /(https?:\/\/|www\.|file:\/\/|wss?:\/\/|bearer\s+|ghp_|github_pat_|(?:sk|pk)[_-][a-z0-9_-]{8,}|aiza[0-9a-z_-]{10,}|akia[0-9a-z]{8,}|eyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{4,}|set-cookie\s*:)/i;
const VALID_FAMILIES = new Set(['F1', 'F2', 'F3', 'F4', 'F5', 'F6', 'F7', 'F8', 'unknown']);
const VALID_USEFULNESS = new Set(['low', 'medium', 'high', 'unrated']);
const VALID_SPLITS = new Set(['train', 'val', 'holdout']);

function sha12(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex').slice(0, 12);
}

function assertSafeString(value, fieldName, maxLen = 64) {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLen) {
    throw new Error(`Invalid string field "${fieldName}"`);
  }
  if (UNSAFE_TEXT_PATTERN.test(value)) {
    throw new Error(`Privacy boundary violation in field "${fieldName}": URL or credential pattern detected`);
  }
  return value;
}

function inferFamilyFromSyntheticProvenance(provenance) {
  const m = /synthetic-(f[1-8])|holdout-[^-]+-(f[1-8])|(media|vod|cms|edu|health|hr|news|static)/i.exec(String(provenance));
  if (!m) return 'unknown';
  const f = (m[1] ?? m[2] ?? '').toUpperCase();
  if (/^F[1-8]$/.test(f)) return f;
  if (m[3]) return 'F8';
  return 'unknown';
}

function deterministicGroupSplit(programGroupKey) {
  const bucket = parseInt(sha12(`split:${programGroupKey}`).slice(0, 4), 16) % 10;
  if (bucket < 6) return 'train';
  if (bucket < 8) return 'val';
  return 'holdout';
}

function normalizeFeatureVector(rawFeatures) {
  const features = {};
  for (const name of EXPORT_FEATURE_NAMES) {
    const value = rawFeatures?.[name];
    if (!Number.isFinite(value) || value < 0 || value > 1 ||
        (name !== 'confidenceScore' && !Number.isInteger(value))) {
      throw new Error('Incomplete or invalid feature vector.');
    }
    features[name] = value;
  }
  if (features.isScopeInScope + features.isScopeOutOfScope > 1 ||
      features.isObservedTier + features.isWhisperOrWeak > 1) {
    throw new Error('Contradictory feature indicators.');
  }
  return features;
}

const REVIEW_OUTCOMES = {
  'reviewed-impact': 'confirmed',
  'expected-behavior': 'false_positive',
  'wrong-context': 'false_positive',
  'insufficient-evidence': 'uncertain',
  'test-fixture': 'excluded',
};

function mapUsefulnessCategory(raw) {
  if (raw === 'useful' || raw === 'high') return 'high';
  if (raw === 'not-useful' || raw === 'low') return 'low';
  if (raw === 'medium') return 'medium';
  return 'unrated';
}

export function buildAnonymizedRowsFromV3Export(exportJson, salt = 'aculyx-v3-export') {
  if (exportJson === null || typeof exportJson !== 'object' || !Array.isArray(exportJson.rows)) {
    throw new Error('Expected ACULYX review export JSON with a "rows" array.');
  }
  const out = [];
  for (let i = 0; i < exportJson.rows.length; i++) {
    const row = exportJson.rows[i];
    if (!row || typeof row !== 'object') continue;
    if (row.reason === 'test-fixture' && row.label === 'excluded') continue;
    const snap = row.featureSnapshot;
    const ctx = row.snapshotContext;
    if (!snap && !ctx) continue;
    if (exportJson.schemaVersion !== 3 || snap?.schemaVersion !== 3 || snap.featureSchemaVersion !== '1.0.0' ||
        !Array.isArray(snap.missingFeatures) || snap.missingFeatures.length ||
        Object.keys(snap.features ?? {}).length !== EXPORT_FEATURE_NAMES.length ||
        typeof row.reason !== 'string' || !Object.hasOwn(REVIEW_OUTCOMES, row.reason) || REVIEW_OUTCOMES[row.reason] !== row.label) {
      throw new Error('Unsupported snapshot or inconsistent review decision.');
    }
    const reviewLabel = row.label === 'confirmed' ? 'high-review' :
      row.label === 'uncertain' ? 'uncertain' : 'low-review';
    const rawGroup = row.projectGroupAlias ?? ctx?.projectGroupAlias;
    const rawCase = ctx?.ephemeralCaseAlias;
    if (typeof rawGroup !== 'string' || typeof rawCase !== 'string' || !rawGroup || !rawCase || rawGroup !== ctx?.projectGroupAlias) {
      throw new Error('Missing or inconsistent review aliases.');
    }
    const programGroupKey = `grp-${sha12(`${salt}:group:${rawGroup}`)}`;
    const caseKey = `case-${sha12(`${salt}:case:${rawGroup}:${rawCase}`)}`;

    const family = VALID_FAMILIES.has(row.family) ? row.family : 'unknown';
    const rawDay = typeof ctx?.coarseDayBucket === 'string' ? ctx.coarseDayBucket : '';
    if (!/^\d{4}-\d{2}-\d{2}$/.test(rawDay) || !Number.isFinite(Date.parse(rawDay)) ||
        new Date(rawDay).toISOString().slice(0, 10) !== rawDay) throw new Error('Invalid review day.');
    const coarseDayBucket = rawDay.slice(0, 7);
    const usefulnessRaw = VALID_USEFULNESS.has(row.usefulness) ? row.usefulness : ctx?.reviewUsefulness;
    const usefulness = mapUsefulnessCategory(usefulnessRaw ?? row.usefulness);
    const dispositionReason = reviewLabel === 'high-review' ? 'corroborated-exposure' :
      reviewLabel === 'uncertain' ? 'insufficient-evidence' : 'other-adjudicated';
    const vulnerabilityDisposition = reviewLabel === 'uncertain' ? 'unresolved' : row.label;
    // A usefulness rating is not confidence. A repeat review does not imply a second reviewer.
    const reviewerConfidence = 'unknown';
    const reviewerCount = 1;

    out.push({
      caseKey,
      programGroupKey,
      featureSchemaVersion: '1.0.0',
      split: deterministicGroupSplit(programGroupKey),
      reviewLabel,
      vulnerabilityDisposition,
      dispositionReason,
      reviewerConfidence,
      reviewerCount,
      humanReviewed: true,
      corpusOrigin: 'human-reviewed-aculyx',
      family,
      coarseDayBucket,
      reviewUsefulness: usefulness,
      ...normalizeFeatureVector(snap.features),
    });
  }
  return out;
}

export function buildAnonymizedRowsFromSyntheticCorpus() {
  return LABELED_CORPUS.map((row) => {
    const programGroupKey = `grp-${sha12(`synthetic:group:${row.siteTemplateId}`)}`;
    const caseKey = `case-${sha12(`synthetic:case:${row.id}`)}`;
    const split = VALID_SPLITS.has(row.split) ? row.split : deterministicGroupSplit(programGroupKey);
    const reviewLabel = assertSafeString(row.label, 'reviewLabel', 24);
    const family = inferFamilyFromSyntheticProvenance(row.provenance);
    const vulnerabilityDisposition =
      reviewLabel === 'high-review' ? 'confirmed' : reviewLabel === 'uncertain' ? 'unresolved' : 'false_positive';
    return {
      caseKey,
      programGroupKey,
      featureSchemaVersion: '1.0.0',
      split,
      reviewLabel,
      vulnerabilityDisposition,
      dispositionReason: reviewLabel === 'uncertain' ? 'insufficient-evidence' : 'other-adjudicated',
      reviewerConfidence: 'low',
      reviewerCount: 0,
      humanReviewed: false,
      corpusOrigin: 'synthetic-authored-fixture',
      family,
      coarseDayBucket: '2026-12',
      reviewUsefulness: 'unrated',
      ...normalizeFeatureVector(row.features),
    };
  });
}

export function verifyLeakageSafeDataset(rows) {
  const seenCases = new Set();
  const groupSplits = new Map();

  for (const row of rows) {
    assertSafeString(row.caseKey, 'caseKey', 32);
    assertSafeString(row.programGroupKey, 'programGroupKey', 32);
    if (!VALID_SPLITS.has(row.split)) {
      throw new Error(`Invalid split "${String(row.split)}"`);
    }
    if (!['high-review', 'low-review', 'uncertain'].includes(row.reviewLabel)) {
      throw new Error(`Invalid reviewLabel "${String(row.reviewLabel)}"`);
    }
    if (seenCases.has(row.caseKey)) {
      throw new Error(`Duplicate caseKey "${row.caseKey}"`);
    }
    seenCases.add(row.caseKey);

    const priorSplit = groupSplits.get(row.programGroupKey);
    if (priorSplit !== undefined && priorSplit !== row.split) {
      throw new Error(`Group split leakage detected for ${row.programGroupKey}: ${priorSplit} vs ${row.split}`);
    }
    groupSplits.set(row.programGroupKey, row.split);

    for (const key of Object.keys(row)) {
      if (!CSV_COLUMNS.includes(key)) {
        throw new Error(`Unexpected non-allowlisted key "${key}"`);
      }
      const val = row[key];
      if (typeof val === 'string' && UNSAFE_TEXT_PATTERN.test(val)) {
        throw new Error(`Unsafe string pattern in "${key}"`);
      }
    }
    normalizeFeatureVector(row);
  }
  return {
    totalRows: rows.length,
    uniqueGroups: groupSplits.size,
    splitIsolationVerified: true,
  };
}

function escapeCsv(value) {
  const str = String(value);
  if (/[",\r\n]/.test(str)) {
    return `"${str.replaceAll('"', '""')}"`;
  }
  return str;
}

export function serializeDatasetCsv(rows) {
  const header = CSV_COLUMNS.join(',');
  const lines = rows.map((row) => CSV_COLUMNS.map((col) => escapeCsv(row[col])).join(','));
  return `${[header, ...lines].join('\n')}\n`;
}

export function serializeDatasetJson(rows) {
  const summary = verifyLeakageSafeDataset(rows);
  const humanReviewedCount = rows.filter((r) => r.humanReviewed === true).length;
  const syntheticCount = rows.filter((r) => r.humanReviewed !== true).length;
  const splitCounts = { train: 0, val: 0, holdout: 0 };
  const labelCounts = { 'high-review': 0, 'low-review': 0, uncertain: 0 };
  let scopeUnknownCount = 0;

  for (const r of rows) {
    splitCounts[r.split]++;
    labelCounts[r.reviewLabel]++;
    if (r.isScopeInScope === 0 && r.isScopeOutOfScope === 0) scopeUnknownCount++;
  }

  return JSON.stringify(
    {
      schemaVersion: '1.0.0',
      datasetNature:
        humanReviewedCount > 0 && syntheticCount === 0
          ? 'human-reviewed-aculyx-v3-export'
          : humanReviewedCount > 0
            ? 'mixed-human-reviewed-and-synthetic-fixture'
            : 'synthetic-starter-fixture-rows-only',
      notice:
        humanReviewedCount === 0
          ? 'Starter dataset exported from scripts/ml/corpus.mjs authored fixtures (humanReviewed=false) matching validate-review-dataset.py. Replace with real --input aculyx-local-reviews.json v3 exports before training.'
          : 'Anonymized from ACULYX v3 feature-snapshot exports with stable hashed caseKey and programGroupKey for leakage-safe group splitting.',
      containsUrlsTokensSecretsBodiesOrPageText: false,
      advisoryOnlyKeepActiveActionsDisabled: true,
      leakageSplitKey: 'programGroupKey',
      splitIsolationVerified: summary.splitIsolationVerified,
      counts: {
        totalRows: summary.totalRows,
        humanReviewedRows: humanReviewedCount,
        syntheticStarterRows: syntheticCount,
        uniqueProgramGroups: summary.uniqueGroups,
        scopeUnknownRows: scopeUnknownCount,
        splits: splitCounts,
        labels: labelCounts,
      },
      featureNames: EXPORT_FEATURE_NAMES,
      rows,
    },
    null,
    2,
  ) + '\n';
}

function parseCliArgs(argv) {
  const opts = { inputPath: null, includeSynthetic: false, outJson: DEFAULT_OUT_JSON, outCsv: DEFAULT_OUT_CSV };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--input' && argv[i + 1]) {
      opts.inputPath = path.resolve(argv[++i]);
    } else if (arg === '--include-synthetic') {
      opts.includeSynthetic = true;
    } else if (arg === '--out-json' && argv[i + 1]) {
      opts.outJson = path.resolve(argv[++i]);
    } else if (arg === '--out-csv' && argv[i + 1]) {
      opts.outCsv = path.resolve(argv[++i]);
    }
  }
  return opts;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename)) {
  const opts = parseCliArgs(process.argv.slice(2));
  const rows = [];
  if (opts.inputPath !== null) {
    if (opts.outCsv === DEFAULT_OUT_CSV || opts.outJson === DEFAULT_OUT_JSON || opts.includeSynthetic) {
      throw new Error('Keep human data separate from fixtures. Use npm run dataset:prepare for local exports.');
    }
    const raw = JSON.parse(fs.readFileSync(opts.inputPath, 'utf8'));
    rows.push(...buildAnonymizedRowsFromV3Export(raw));
  }
  if (opts.inputPath === null || opts.includeSynthetic) {
    rows.push(...buildAnonymizedRowsFromSyntheticCorpus());
  }
  if (rows.length === 0) {
    throw new Error('No eligible v3 feature-snapshot rows found to export.');
  }
  verifyLeakageSafeDataset(rows);
  fs.writeFileSync(opts.outCsv, serializeDatasetCsv(rows), 'utf8');
  fs.writeFileSync(opts.outJson, serializeDatasetJson(rows), 'utf8');
  console.log(`Wrote ${rows.length} anonymized rows -> ${opts.outCsv} & ${opts.outJson}`);
}
