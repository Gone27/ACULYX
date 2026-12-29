/** Local, operator-controlled comparison registry. Never writes into the extension. */
import { existsSync, lstatSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { SHADOW_MODEL_ARTIFACT as bundled } from '../../src/leads/ml/model-artifact';
import { outsideWorkspace, prepareReviews, readBatches } from './prepare-reviews';
import { check, digest, evaluate, fit, membership, ReviewError, type Candidate, type Report } from './review-agreement';

const encode = (value: unknown) => JSON.stringify(value, null, 2) + '\n';
const isDigest = (id: unknown): id is string => typeof id === 'string' && /^[a-f0-9]{64}$/.test(id);
const privateWrite = { mode: 0o600, flag: 'wx', flush: true } as const;
const invalid = 'Registry integrity check failed. Restore the private registry from a trusted backup.';
const usage = 'See docs/REVIEW_TRAINING.md for the command and required confirmation.';
interface State {
  development: string[];
  reserved: string[];
  trained: string[];
  reports: string[];
  approved: string[];
  stack: string[];
}
function saveState(directory: string, state: State) {
  const temporary = path.join(directory, randomUUID() + '.tmp');
  writeFileSync(temporary, encode({ state, checksum: digest(encode(state)) }), privateWrite);
  renameSync(temporary, path.join(directory, 'state.json'));
}
function loadState(directory: string): State {
  const file = path.join(directory, 'state.json');
  check(lstatSync(file).isFile(), invalid);
  const { state, checksum } = JSON.parse(readFileSync(file, 'utf8')) as { state: State; checksum: string };
  check(checksum === digest(encode(state)), invalid);
  for (const items of [state.development, state.reserved, state.trained, state.reports, state.approved, state.stack]) {
    check(Array.isArray(items) && items.every(isDigest), invalid);
  }
  return state;
}

function registry(directory: string) {
  const state = loadState(directory);
  function read<T>(kind: 'candidate' | 'report', id: string): T {
    check(isDigest(id), invalid);
    const file = path.join(directory, 'review-' + kind + '-' + id + '.json');
    check(lstatSync(file).isFile(), invalid);
    const text = readFileSync(file, 'utf8');
    check(digest(text) === id, invalid);
    return JSON.parse(text) as T;
  }
  function publish(kind: 'candidate' | 'report', value: Candidate | Report) {
    const text = encode(value);
    const id = digest(text);
    const file = path.join(directory, 'review-' + kind + '-' + id + '.json');
    if (existsSync(file)) read(kind, id);
    else writeFileSync(file, text, privateWrite);
    return id;
  }
  function referenceAt(index: number) {
    const id = state.stack[index];
    if (id === undefined) return { id: bundled.artifactSha256, model: bundled };
    check(state.approved.includes(id) && state.reports.includes(id), invalid);
    const report = read<Report>('report', id);
    const candidate = read<Candidate>('candidate', report.candidateId);
    check(report.eligibleForOfflineApproval && candidate.bundledSha256 === bundled.artifactSha256 &&
      report.datasetSha256 === candidate.datasetSha256 && report.parent === candidate.parent &&
      candidate.parent === (state.stack[index - 1] ?? bundled.artifactSha256), invalid);
    return { id, model: candidate.model };
  }
  return { state, read, publish, referenceAt };
}

function runLocked(directory: string, inbox: string, action: string, id: string | undefined) {
  const { state, read, publish, referenceAt } = registry(directory);
  const current = referenceAt(state.stack.length - 1);
  const commit = () => saveState(directory, state);
  if (action === 'status') {
    return { offlineReference: current.id, reports: state.reports, candidates: state.trained,
      canRollback: state.stack.length > 0, extensionChanged: false };
  }
  if (action === 'rollback') {
    check(id === current.id && state.stack.length, 'Specify the active offline report digest to roll back.');
    const previous = referenceAt(state.stack.length - 2);
    state.stack.pop();
    commit();
    return { offlineReference: previous.id, extensionChanged: false };
  }
  const prepared = prepareReviews(readBatches(inbox));
  const development = membership(prepared.rows.filter(r => r.split !== 'holdout'));
  const held = membership(prepared.rows.filter(r => r.split === 'holdout'));
  const reserved = new Set(state.reserved);
  const seen = new Set(state.development);
  check(!development.some(key => reserved.has(key)), 'Development overlaps a previously evaluated holdout.');
  const candidate = fit(prepared, current.model, current.id);
  const candidateId = digest(encode(candidate));
  if (action === 'approve') {
    check(id && state.reports.includes(id) && !state.approved.includes(id), 'Expected an unused evaluation report digest.');
    const original = read<Report>('report', id);
    check(original.candidateId === candidateId, 'Candidate, reference or dataset has changed.');
    read<Candidate>('candidate', candidateId);
    const verified = evaluate(prepared, candidate, current.model, candidateId);
    check(digest(encode(verified)) === id, 'Evaluation failed to reproduce.');
    check(verified.eligibleForOfflineApproval, 'Approval blocked. Review the recorded failures.');
    state.stack.push(id);
    state.approved.push(id);
    commit();
    return { offlineReference: id, extensionChanged: false };
  }

  if (action === 'evaluate' && id === candidateId && state.trained.includes(candidateId) &&
      held.every(key => reserved.has(key))) {
    read<Candidate>('candidate', candidateId);
    const prior = evaluate(prepared, candidate, current.model, candidateId);
    const reportId = digest(encode(prior));
    check(state.reports.includes(reportId), 'This holdout has already been used.');
    publish('report', prior);
    return { reportId, report: prior, replay: true };
  }
  check(!held.some(key => reserved.has(key) || seen.has(key)),
    'This holdout overlaps earlier data. Keep the registry and collect fresh independent groups.');
  if (action === 'train') {
    publish('candidate', candidate);
    if (!state.trained.includes(candidateId)) state.trained.push(candidateId);
    state.development = [...new Set([...state.development, ...development])];
    commit();
    return { candidateId, validation: candidate.validation, training: candidate.training,
      warning: 'Evaluation consumes these held-out groups even if the candidate fails.' };
  }
  check(id === candidateId && state.trained.includes(candidateId), 'Candidate, reference or dataset has changed.');
  read<Candidate>('candidate', candidateId);
  const report = evaluate(prepared, candidate, current.model, candidateId);
  const reportId = digest(encode(report));
  // Reserve membership before exposing any results. A failed write can be
  // recovered by repeating this exact evaluation against the same input.
  state.reserved.push(...held);
  state.reports.push(reportId);
  commit();
  publish('report', report);
  return { reportId, report };
}

export function runReviewWorkflow(args: string[]) {
  const [action, root, id, confirmation] = args;
  check(action && root && (
    (action === 'status' && args.length === 2) ||
    (action === 'train' && args.length === 3 && id === '--attest-human') ||
    (['evaluate', 'approve', 'rollback'].includes(action) && args.length === 4 &&
      isDigest(id) && confirmation === '--confirm')
  ), usage);
  check(lstatSync(root).isDirectory(), 'Expected a private inbox directory.');
  const inbox = outsideWorkspace(root);
  const parent = outsideWorkspace(path.dirname(inbox));
  const directory = path.join(parent, '.aculyx-review-registry');
  if (!existsSync(directory)) {
    check(action === 'train', 'Train a candidate first.');
    mkdirSync(directory, { mode: 0o700 });
    saveState(directory, { development: [], reserved: [], trained: [], reports: [], approved: [], stack: [] });
  }
  check(lstatSync(directory).isDirectory() && directory !== inbox, invalid);
  const lock = path.join(directory, 'workflow.lock');
  writeFileSync(lock, '', privateWrite);
  try {
    return runLocked(directory, inbox, action, id);
  } finally {
    unlinkSync(lock);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    console.log(encode(runReviewWorkflow(process.argv.slice(2))));
  } catch (error) {
    console.error(error instanceof ReviewError ? error.message :
      'Review workflow stopped. Check the inbox, registry integrity, permissions and concurrent use.');
    process.exitCode = 1;
  }
}
