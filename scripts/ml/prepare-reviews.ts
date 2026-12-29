/** Offline, opt-in data preparation only. No browser storage, network or model writes. */
import { createHash, randomBytes } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { isFeatureSnapshotV3 } from '../../src/shared/reporting/feature-snapshot';
import { ML_FEATURE_NAMES } from '../../src/leads/ml/features';
import {
  buildAnonymizedRowsFromSyntheticCorpus, buildAnonymizedRowsFromV3Export,
  serializeDatasetCsv, verifyLeakageSafeDataset, type AnonymizedMlRow as Row,
} from './export-anonymized-dataset.mjs';

const groupPattern = /^group-[a-f0-9]{16}$/;
const ratings = new Set<unknown>([undefined, 'useful', 'not-useful', 'unrated']);
const allowedFields = new Set(['reason', 'label', 'family', 'rule', 'ruleset', 'version', 'reviewedAt',
  'projectGroupAlias', 'usefulness', 'featureSnapshot', 'snapshotContext', 'consistencyAgreement']);

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function requireValid(condition: unknown): asserts condition {
  if (!condition) throw new Error('Invalid review data. Check the v3 export and project grouping.');
}

function vector(row: Row) {
  return JSON.stringify(ML_FEATURE_NAMES.map(name => row[name]));
}

// Keep at most one representative per exact model input. No majority votes, even
// when an old export is copied many times. Never move a vector between splits.
function indexReviews() {
  const entries = new Map<string, {
    row: Row; conflict: boolean; crossSplit: boolean; count: number;
  }>();
  let inputRows = 0;
  function add(row: Row, disagreement = false) {
    inputRows++;
    const key = vector(row);
    const entry = entries.get(key);
    if (!entry) {
      entries.set(key, { row, conflict: disagreement,
        crossSplit: false, count: 1 });
      return;
    }
    entry.count++;
    entry.conflict ||= disagreement || entry.row.reviewLabel !== row.reviewLabel;
    entry.crossSplit ||= entry.row.split !== row.split;
    // A deterministic tie-breaker for non-feature metadata, independent of input order.
    if (JSON.stringify(row) < JSON.stringify(entry.row)) entry.row = row;
  }

  function finish() {
    const rows: Row[] = [];
    const excluded = { conflict: 0, uncertain: 0, crossSplit: 0, repeated: 0 };
    const counts = () => ({ 'high-review': 0, 'low-review': 0 });
    const splits = { train: counts(), val: counts(), holdout: counts() };
    for (const { row, conflict, crossSplit, count } of entries.values()) {
      if (conflict) excluded.conflict += count;
      else if (row.reviewLabel === 'uncertain') excluded.uncertain += count;
      else if (crossSplit) excluded.crossSplit += count;
      else {
        excluded.repeated += count - 1;
        splits[row.split][row.reviewLabel]++;
        rows.push(row);
      }
    }
    rows.sort((a, b) => a.caseKey.localeCompare(b.caseKey, 'en'));
    const { uniqueGroups } = verifyLeakageSafeDataset(rows);
    const bothLabelsInEverySplit = Object.values(splits).every(s => s['high-review'] && s['low-review']);
    const report = { inputRows, distinctVectors: entries.size, excluded, kept: rows.length,
      uniqueGroups, splits, bothLabelsInEverySplit };
    return { rows, report };
  }
  return { add, finish };
}

export function auditFixtures() {
  const index = indexReviews();
  for (const row of buildAnonymizedRowsFromSyntheticCorpus()) index.add(row);
  return { source: 'synthetic-only', ...index.finish().report };
}

export function prepareReviews(exports: Iterable<{ group: string; data: unknown }>) {
  const index = indexReviews();
  let files = 0, noSnapshot = 0, fixtures = 0;
  for (const { group, data } of exports) {
    requireValid(groupPattern.test(group) && record(data) && data.schemaVersion === 3 &&
      Array.isArray(data.rows) && data.rows.length <= 2000);
    files++;
    const cases = new Map<string, string>();
    for (const raw of data.rows as unknown[]) {
      requireValid(record(raw) && Object.keys(raw).every(k => allowedFields.has(k)));
      if (raw.reason === 'test-fixture' && raw.label === 'excluded') { fixtures++; continue; }
      if (raw.featureSnapshot === undefined && raw.snapshotContext === undefined) { noSnapshot++; continue; }
      const ctx = raw.snapshotContext;
      requireValid(isFeatureSnapshotV3(raw.featureSnapshot) && record(ctx) &&
        typeof raw.family === 'string' && /^F[1-8]$/.test(raw.family) &&
        typeof raw.reason === 'string' &&
        typeof ctx.projectGroupAlias === 'string' && /^proj-[a-f0-9]{12}$/.test(ctx.projectGroupAlias) &&
        ctx.projectGroupAlias === raw.projectGroupAlias &&
        typeof ctx.ephemeralCaseAlias === 'string' && /^case-[a-f0-9]{12}$/.test(ctx.ephemeralCaseAlias) &&
        typeof ctx.ephemeralSessionAlias === 'string' && /^sess-[a-f0-9]{12}$/.test(ctx.ephemeralSessionAlias) &&
        ratings.has(raw.usefulness) && ratings.has(ctx.reviewUsefulness) &&
        (raw.usefulness === undefined || ctx.reviewUsefulness === undefined || raw.usefulness === ctx.reviewUsefulness) &&
        (raw.consistencyAgreement === undefined || typeof raw.consistencyAgreement === 'boolean'));
      // The browser deliberately rotates aliases. Group by a persistent random
      // folder chosen locally by the reviewer. Never derive IDs from page data.
      const [row] = buildAnonymizedRowsFromV3Export({ schemaVersion: 3, rows: [
        { ...raw, projectGroupAlias: group, snapshotContext: { ...ctx, projectGroupAlias: group } },
      ] });
      requireValid(row);
      const key = vector(row);
      const prior = cases.get(ctx.ephemeralCaseAlias);
      requireValid(prior === undefined || prior === key);
      cases.set(ctx.ephemeralCaseAlias, key);
      row.caseKey = 'case-' + createHash('sha256').update(group + ':' + key).digest('hex').slice(0, 12);
      index.add(row, raw.consistencyAgreement === false);
    }
  }
  requireValid(files > 0);
  const { rows, report } = index.finish();
  return { rows, report: { source: 'local-v3', files, totalRows: report.inputRows + noSnapshot + fixtures,
    noSnapshot, fixtures, ...report } };
}

export function outsideWorkspace(directory: string) {
  const root = realpathSync(fileURLToPath(new URL('../../', import.meta.url)));
  const resolved = realpathSync(directory);
  const relative = path.relative(root, resolved);
  requireValid(path.isAbsolute(relative) || relative === '..' || relative.startsWith('..' + path.sep));
  return resolved;
}

export function* readBatches(inbox: string) {
  for (const group of readdirSync(inbox).sort()) {
    const folder = path.join(inbox, group);
    requireValid(groupPattern.test(group) && lstatSync(folder).isDirectory());
    for (const file of readdirSync(folder).sort()) {
      const input = path.join(folder, file);
      const stat = lstatSync(input);
      requireValid(file.endsWith('.json') && stat.isFile() && stat.size <= 16 * 1024 * 1024);
      const data: unknown = JSON.parse(readFileSync(input, 'utf8').replace(/^\uFEFF/, ''));
      yield { group, data };
    }
  }
}

export function runPreparation(args: string[]) {
  if (args[0] === '--audit-fixtures' && args.length === 1) return auditFixtures();
  const init = args[0] === '--new-group';
  const root = args[init ? 1 : 0];
  requireValid(root && args.length === (init ? 2 : 1) && !root.startsWith('--'));
  const parent = outsideWorkspace(path.dirname(path.resolve(root)));
  const inbox = path.join(parent, path.basename(path.resolve(root)));
  if (init) {
    mkdirSync(inbox, { recursive: true, mode: 0o700 });
    requireValid(lstatSync(inbox).isDirectory());
    outsideWorkspace(inbox);
    const group = 'group-' + randomBytes(8).toString('hex');
    mkdirSync(path.join(inbox, group), { mode: 0o700 });
    return { createdGroup: group };
  }
  requireValid(lstatSync(inbox).isDirectory());
  const { rows, report } = prepareReviews(readBatches(outsideWorkspace(inbox)));
  if (!rows.length) return { ...report, output: null };
  const csv = serializeDatasetCsv(rows);
  const digest = createHash('sha256').update(csv).digest('hex');
  const output = 'reviews-' + digest.slice(0, 16) + '.csv';
  const file = path.join(parent, output);
  try {
    writeFileSync(file, csv, { flag: 'wx', mode: 0o600 });
  } catch (error) {
    if (!record(error) || error.code !== 'EEXIST' || !lstatSync(file).isFile() ||
        readFileSync(file, 'utf8') !== csv) throw error;
  }
  return { ...report, output, sha256: digest };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    console.log(JSON.stringify(runPreparation(process.argv.slice(2)), null, 2));
  } catch {
    console.error('Preparation stopped. Check the private inbox, v3 JSON and output permissions. See docs/REVIEW_DATASET.md.');
    process.exitCode = 1;
  }
}
