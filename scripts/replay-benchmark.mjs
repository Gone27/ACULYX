import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { validateReplayCapture, validReplayDate, validReplayUrl } from './replay-privacy.ts';
import { buildCliReport, selectHarInput } from '../src/cli.ts';
import { MEDIA_SPEC_VERSION } from '../src/leads/media-contracts.ts';
import { ML_FEATURE_SCHEMA_VERSION } from '../src/leads/ml/features.ts';

const root = fileURLToPath(new URL('../', import.meta.url));
const manifestPath = path.resolve(process.argv[2] ?? path.join(root, 'tests/fixtures/replay-manifest.json'));
const readText = file => fs.readFileSync(file, 'utf8').replaceAll('\r\n', '\n');
const digest = data => createHash('sha256').update(data).digest('hex');
const manifestText = readText(manifestPath);
const manifest = JSON.parse(manifestText);
const alias = value => typeof value === 'string' && /^[a-z0-9][a-z0-9._-]{0,79}$/i.test(value);
if (!Array.isArray(manifest.cases) || !manifest.cases.length || manifest.mode !== 'passive' ||
    !validReplayDate(manifest.preparedOn) || !alias(manifest.revision) ||
    ![manifest.scope, manifest.sensor].every(value => typeof value === 'string' && /^[a-z0-9 ._-]{1,100}$/i.test(value))) {
  throw new Error('Expected passive offline cases');
}
const extensionVersion = JSON.parse(readText(path.join(root, 'package.json'))).version;
if (manifest.extensionVersion !== extensionVersion || manifest.build !== 'CLI' ||
    manifest.mediaSpecVersion !== MEDIA_SPEC_VERSION || manifest.mlFeatureSchema !== ML_FEATURE_SCHEMA_VERSION) {
  throw new Error('Replay manifest and build versions differ. Review the corpus before updating its pins.');
}
const hash = createHash('sha256');
function hashTree(dir) {
  for (const name of fs.readdirSync(dir).sort()) {
    const entry = path.join(dir, name);
    if (fs.statSync(entry).isDirectory()) hashTree(entry);
    else hash.update(path.relative(root, entry).replaceAll('\\', '/')).update('\0').update(readText(entry));
  }
}
hashTree(path.join(root, 'src/rules'));
const rulesHash = hash.digest('hex');
if (manifest.rulesHash !== rulesHash) {
  throw new Error('Replay rules differ from the reviewed manifest. Current rules SHA-256 ' + rulesHash);
}
const report = {
  extensionVersion,
  rulesHash, mediaSpecVersion: MEDIA_SPEC_VERSION, mlFeatureSchema: ML_FEATURE_SCHEMA_VERSION,
  build: 'CLI', runtime: process.version, sensor: manifest.sensor, scope: manifest.scope,
  manifestDigest: digest(manifestText), preparedOn: manifest.preparedOn, mode: manifest.mode,
  corpus: manifest.revision, applicable: 0, detected: 0, benignPages: 0, falsePositives: 0,
  informationals: 0, byApp: [], byFamily: Object.create(null), priorityMisses: [], incomplete: [], cases: [],
};
const appMetrics = new Map();
const ids = new Set();
const seenInputs = new Set();
const falsePositiveRules = new Set();
const codePattern = /^[A-Z][A-Z0-9-]{1,24}-[0-9]{3}$/;
for (const item of manifest.cases) {
  if (typeof item?.id !== 'string' || !/^[a-z0-9-]{1,80}$/.test(item.id) || ids.has(item.id)) {
    throw new Error('Missing, invalid or duplicate benchmark case ID');
  }
  ids.add(item.id);
  let stage = 'manifest';
  try {
    const expected = new Set(item.expected.map(entry => entry.rule));
    const expectedInfo = new Set(item.expectedInfo ?? []);
    const synthetic = item.source === 'synthetic';
    if (synthetic ? item.capturedOn != null : item.source !== 'capture' || !validReplayDate(item.capturedOn) ||
        item.capturedOn > manifest.preparedOn) throw new Error();
    if (!alias(item.app) || !alias(item.version) || !validReplayUrl(item.url) ||
        !Array.isArray(item.expected) || (item.expectedInfo !== undefined &&
          (!Array.isArray(item.expectedInfo) || expectedInfo.size !== item.expectedInfo.length))) throw new Error();
    if (typeof item.benign !== 'boolean' || item.benign !== (expected.size === 0) ||
        expected.size !== item.expected.length || !item.app || !item.version ||
        !item.expected.every(entry => codePattern.test(entry.rule) && ['P0', 'P1', 'P2', 'P3'].includes(entry.priority) &&
          ['critical', 'high', 'medium', 'low'].includes(entry.severity)) ||
        ![...expectedInfo].every(rule => codePattern.test(rule) && !expected.has(rule))) {
      throw new Error();
    }
    stage = 'fixture-integrity';
    if (typeof item.fixture !== 'string' || !/^(?:[a-z0-9_-]+\/)*[a-z0-9_.-]+\.har$/i.test(item.fixture)) throw new Error();
    const directory = fs.realpathSync(path.dirname(manifestPath));
    const fixture = fs.realpathSync(path.resolve(directory, item.fixture));
    const relative = path.relative(directory, fixture);
    if (relative.startsWith('..') || path.isAbsolute(relative) || !fixture.toLowerCase().endsWith('.har')) throw new Error();
    const data = readText(fixture);
    if (digest(data) !== item.sha256) throw new Error();
    stage = 'capture-privacy';
    const har = JSON.parse(data);
    validateReplayCapture(har);
    stage = 'capture';
    const input = selectHarInput(har, item.url);
    if (item.omitHeader !== undefined) {
      if (item.source !== 'synthetic' || !Object.hasOwn(input.headers, item.omitHeader)) throw new Error();
      delete input.headers[item.omitHeader];
    }
    const sortedHeaders = Object.fromEntries(Object.entries(input.headers).sort(([a], [b]) => a.localeCompare(b, 'en')));
    const inputDigest = digest(JSON.stringify({ ...input, headers: sortedHeaders }));
    stage = 'duplicate-input';
    if (seenInputs.has(inputDigest)) throw new Error();
    seenInputs.add(inputDigest);
    stage = 'audit';
    const audit = buildCliReport(input);
    if (audit.score === null) throw new Error();
    const observed = new Map();
    const info = new Set();
    for (const finding of audit.findings) {
      if (finding.severity === 'info') info.add(finding.ruleId);
      else observed.set(finding.ruleId, finding.severity);
    }
    const missing = [...expected].filter(rule => !observed.has(rule));
    const extra = [...observed.keys()].filter(rule => !expected.has(rule));
    const severityChanges = item.expected.filter(({ rule, severity }) =>
      observed.has(rule) && observed.get(rule) !== severity).map(({ rule }) => rule);
    const infoChanges = [...new Set([...expectedInfo, ...info])].filter(rule => expectedInfo.has(rule) !== info.has(rule));
    for (const { rule, priority } of item.expected) {
      const family = rule.split('-')[0];
      const counts = report.byFamily[family] ??= { detected: 0, applicable: 0 };
      counts.applicable++;
      if (observed.has(rule)) counts.detected++;
      else if (['P0', 'P1'].includes(priority)) report.priorityMisses.push({ case: item.id, rule });
    }
    report.applicable += expected.size;
    report.detected += expected.size - missing.length;
    if (item.benign) {
      report.benignPages++;
      report.falsePositives += extra.length;
      for (const rule of extra) falsePositiveRules.add(rule);
    }
    report.informationals += info.size;
    const key = JSON.stringify([item.app, item.version, item.source]);
    const metrics = appMetrics.get(key) ?? {
      app: item.app, version: item.version, source: item.source, applicable: 0, detected: 0,
      benignPages: 0, falsePositives: 0,
    };
    metrics.applicable += expected.size;
    metrics.detected += expected.size - missing.length;
    if (item.benign) {
      metrics.benignPages++;
      metrics.falsePositives += extra.length;
    }
    appMetrics.set(key, metrics);
    report.cases.push({ id: item.id, capturedOn: synthetic ? null : item.capturedOn, app: item.app, version: item.version, source: item.source,
      digest: item.sha256, inputDigest, missing, extra, severityChanges, infoChanges });
  } catch {
    report.incomplete.push({ id: item.id, stage });
  }
}
report.byApp = [...appMetrics.values()];
report.uniqueFalsePositiveRules = falsePositiveRules.size;
report.falseNegatives = report.applicable - report.detected;
const recall = report.applicable ? report.detected / report.applicable : null;
const falsePositivesPer100 = report.benignPages ? 100 * report.falsePositives / report.benignPages : null;
console.log(JSON.stringify({ ...report, recall, falsePositivesPer100 }, null, 2));
if (recall === null || recall < 0.9 || falsePositivesPer100 === null || falsePositivesPer100 > 5 ||
    report.incomplete.length || report.priorityMisses.length || report.cases.some(item => item.extra.length || item.missing.length ||
      item.infoChanges.length || item.severityChanges.length)) {
  process.exitCode = 1;
}
