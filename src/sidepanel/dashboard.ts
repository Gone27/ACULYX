import { refreshMessages, type RefreshIssue } from '../shared/local-status';
import type { Finding, TabState } from '../shared/types';
import type { Lead } from '../leads/types';

export type DashboardAccess = 'checking' | 'unsupported' | 'off' | 'conflict' | 'broad-missing' | 'permission' | 'denied' | 'allowed' | 'error';
type Action = 'settings' | 'permission' | 'reload' | 'retry' | 'findings' | 'coverage' | 'none';
type Kind = 'loading' | 'unsupported' | 'paused' | 'permission' | 'collecting' | 'partial' | 'reviewed' | 'findings' | 'stale';
type Severity = Exclude<Finding['severity'], 'pass'>;
export interface PreviewRow {
  id: string;
  source: 'site' | 'lead' | 'media';
  title: string;
  reason: string;
  severity: Severity;
  confidence: number;
  host: string;
}
export interface DashboardInput {
  access: DashboardAccess;
  resolved: boolean;
  failed: boolean;
  issue?: RefreshIssue | null;
  page: TabState | null;
  leads: readonly Lead[];
  media: readonly Lead[];
  mediaIncomplete: boolean;
  hostname: string;
}

const severityOrder = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
function hostOf(url: string | undefined, fallback: string): string {
  try { return new URL(url ?? '').hostname || fallback; } catch { return fallback; }
}

function briefReason(value: string): string {
  const text = value.trim().replace(/\s+/g, ' ');
  if (text.length <= 128) return text;
  const end = text.lastIndexOf(' ', 127);
  return text.slice(0, end > 64 ? end : 127) + '…';
}

function headline(kind: Kind, status: string, message: string, why: string, action: Action = 'none', label = '') {
  return { kind, status, message, why, action, label };
}

/** Permission and freshness take precedence over cached evidence, even when it has a valid grade. */
export function dashboardSnapshot(input: DashboardInput) {
  const { access, page, hostname } = input;
  const rows: PreviewRow[] = [];
  const site: Finding[] = [];
  const unavailable = (result: ReturnType<typeof headline>) => ({
    ...result, rows, site, high: 0, captured: false, complete: false, coverage: null, assessed: false,
  });
  if (access === 'unsupported' || page?.coverage?.isRestricted === true) return unavailable(headline('unsupported',
    'Not supported on this page', 'ACULYX cannot inspect this browser page.',
    'Open a regular HTTP or HTTPS page to see its security settings.'));
  if (access === 'off') return unavailable(headline('paused', 'Monitoring is off',
    'No new site data is being collected.', 'Choose how ACULYX monitors sites. Opening settings makes no changes.',
    'settings', 'Review monitoring settings'));
  if (access === 'conflict' || access === 'broad-missing') return unavailable(headline('paused', 'Capture paused',
    access === 'conflict' ? 'Browser access covers more sites than your monitoring settings allow.' : 'Access to all sites is missing.',
    'Review browser access or choose individual sites. No permissions change until you approve.',
    'settings', 'Review monitoring settings'));
  if (access === 'permission' || access === 'denied') return unavailable(headline('permission', 'Permission needed',
    access === 'denied' ? 'Access was denied. This site is still unmonitored.' : 'Permission is needed to monitor this site.',
    'Allow ACULYX to read response headers and cookie details on this scheme and host, across all ports. This does not change mode.',
    'permission', 'Grant access to this site'));
  if (input.failed || access === 'error') return unavailable(headline('stale', 'Update failed',
    'ACULYX could not refresh this site.', refreshMessages[input.issue ?? (access === 'error' ? 'permission_error' : 'missing_response')],
    'retry', 'Retry'));
  if (access === 'checking' || !input.resolved) return unavailable(headline('loading', 'Checking this site…',
    'Checking access and available results…', ''));

  const coverage = page?.coverage ?? null;
  const captured = !!coverage && Number.isSafeInteger(coverage.hopsCaptured) && coverage.hopsCaptured > 0;
  const assessed = captured && !!page && Array.isArray(page.findings) && /^[ABCDF]$/.test(page.grade) &&
    Number.isFinite(page.score) && page.score >= 0 && page.score <= 100 && Number.isFinite(new Date(page.updatedAt).getTime()) && page.updatedAt > 0;
  const last = page?.hops?.at(-1);
  const complete = assessed && last !== undefined && last.status >= 200 && last.status < 300 && coverage.hopsCaptured === coverage.hopsExpected &&
    page.hops.length === coverage.hopsCaptured &&
    coverage.hasCache === false && coverage.hasServiceWorker === false && (coverage.blindSpots?.length ?? 0) === 0 &&
    !input.mediaIncomplete && ![...page.findings, ...(page.captureFindings ?? [])].some(f => f.outcome === 'not-observed' || f.outcome === 'partial-coverage');

  if (assessed) {
    for (const finding of page.findings) {
      if (finding.severity === 'pass' || finding.severity === 'info' || finding.outcome === 'pass' ||
          finding.outcome === 'not-applicable' || finding.outcome === 'not-observed') continue;
      rows.push({ id: String(site.length), source: 'site', title: finding.title, severity: finding.severity,
        reason: (finding.impact ?? '') || finding.recommendation || 'A browser protection may be missing.',
        confidence: finding.confidence === 'heuristic' ? 0.5 : 1, host: hostOf(finding.sourceUrl, hostname) });
      site.push(finding);
    }
  }
  for (const lead of [...input.leads, ...input.media]) {
    if (lead.triageState === 'resolved' || lead.triageState === 'false_positive' || lead.verdict?.status === 'false_positive') continue;
    const media = lead.mediaObservation;
    if (media?.isBareImage === true && media.hasSensitiveContextClue !== true && !media.relationType) continue;
    rows.push({ id: lead.id, source: media ? 'media' : 'lead', title: lead.title, severity: lead.potential,
      confidence: Number.isFinite(lead.confidence) ? lead.confidence : 0,
      reason: media ? 'A file was referenced. Its access permissions have not been checked.' :
        (lead.explain?.observed ?? '') || (lead.verdict?.summary ?? '') || (lead.needs?.[0] ?? '') || 'Review the observed evidence before drawing a conclusion.',
      host: hostOf(lead.url, hostname) });
  }
  rows.sort((a, b) => severityOrder[b.severity] - severityOrder[a.severity] || b.confidence - a.confidence || a.id.localeCompare(b.id));
  for (const row of rows.slice(0, 3)) row.reason = briefReason(row.reason);
  const high = rows.filter(row => row.severity === 'high' || row.severity === 'critical').length;
  const status = 'Monitoring this site';
  let result;
  if (rows.length) {
    result = headline('findings', status, rows.length === 1 ? '1 finding needs review.' : rows.length + ' findings need review.',
      (high ? high + ' high-priority. ' : '') + (complete ? '' : 'Coverage is incomplete. ') +
        'Review the evidence in Findings. This runs no checks.', 'findings', 'Review findings');
  } else if (!captured) {
    result = headline('collecting', status, 'No results yet. Browse the site while monitoring is on.',
      'Reloading lets ACULYX observe the page response. Save any unfinished work first.', 'reload', 'Reload page to start capture');
  } else if (!complete) {
    result = headline('partial', status, 'Only part of this page could be reviewed.',
      'Some data is missing or may be out of date. Check what ACULYX could observe.', 'coverage', 'Check coverage');
  } else {
    result = headline('reviewed', status, 'No matching issues were found in the data ACULYX reviewed.',
      'This result applies only to the data observed on this page.', 'coverage', 'View coverage');
  }
  return { ...result, rows, site, captured, complete, coverage, assessed, high };
}
