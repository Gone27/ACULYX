import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import process from 'node:process';
import { isIP, isIPv4 } from 'node:net';
import { lookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns';
import packageInfo from '../package.json';
import fixesData from './cli/fixes.json';
import { SCORE_VERSION } from './shared/constants';
import { maskLocation } from './leads/sieve/mask';
import { redactAllSecrets } from './shared/reporting/report-builder';
import { sanitizeFindingForExport, sanitizeTrustForExport } from './shared/export';
import { runRules } from './rules/engine';
import { isAuthenticationHeader } from './rules/utils';
import type { CookieRecord, Finding, Hop, Grade, ScoreBreakdown, SubdomainTrustAnalysis, BaselineMetadata } from './shared/types';

type ImportSource = 'imported HAR' | 'imported ACULYX HAR with partial header coverage';

interface CliInput {
  importSource?: ImportSource;
  url: string;
  status?: number;
  headers: Record<string, string>;
  cookies?: CookieRecord[];
}

interface FixSuggestion {
  summary: string;
  snippet?: string;
  note?: string;
}

export interface CliReport {
  importSource?: ImportSource;
  freshCapture?: false;
  generatedAt: string;
  target: string;
  score: number | null;
  grade: Grade | null;
  qualityScore: number | null;
  qualityGrade: Grade | null;
  scoreVersion: string;
  scoreBreakdown: ScoreBreakdown[];
  findings: Array<Finding & { fix?: FixSuggestion }>;
  subdomainTrust: SubdomainTrustAnalysis | null;
  metadata?: BaselineMetadata;
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: { driver: { name: string; version: string; informationUri: string; rules: Array<Record<string, unknown>> } };
    results: Array<Record<string, unknown>>;
    properties: Record<string, unknown>;
  }>;
}

const ruleFixes = fixesData.rules as Record<string, FixSuggestion>;
const severityOrder = ['critical', 'high', 'medium', 'low', 'info'] as const;

function isPrivateHeader(name: string): boolean {
  return name === 'cookie' || name === 'set-cookie' || isAuthenticationHeader(name);
}

function safeHeaderValue(name: string, value: string): string {
  if (isPrivateHeader(name)) return '[redacted]';
  // A header can contain multiple URL references, including network paths without a scheme.
  const cleaned = value.replace(/\/\/[^/?#\s<>"']+@/g, '//');
  if (name === 'location' || name === 'content-location' || name === 'referer') return maskLocation(cleaned);
  if (!/[?#]|\/\//.test(cleaned)) return cleaned;
  return redactAllSecrets(cleaned.replace(/([?&][^=&#\s"'<>]+=)[^&#\s"'<>]+/g, '$1[REDACTED]'));
}

export function redactHeaders(headers: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(headers).map(([name, value]) => {
    const lower = name.trim().toLowerCase();
    return [lower, safeHeaderValue(lower, value)];
  }));
}

export function redactResponseHeaders(source: Headers): Record<string, string> {
  const headers: Record<string, string> = {};
  source.forEach((value, name) => {
    const lower = name.trim().toLowerCase();
    headers[lower] = safeHeaderValue(lower, value);
  });
  return headers;
}

function redactHarHeaders(value: unknown): Record<string, string> {
  if (!Array.isArray(value)) throw new Error('HAR response headers must be an array.');
  const headers: Record<string, string> = {};
  for (const headerValue of value) {
    const header = requireRecord(headerValue, 'HAR response header');
    if (typeof header.name !== 'string' || typeof header.value !== 'string') continue;
    const name = header.name.trim().toLowerCase();
    const sanitizedValue = safeHeaderValue(name, header.value);
    headers[name] = headers[name] === undefined
      ? sanitizedValue
      : isPrivateHeader(name)
        ? '[redacted]'
        : `${headers[name]}, ${sanitizedValue}`;
  }
  return headers;
}

function normalizeMatchUrl(value: string): string {
  const url = new URL(value);
  url.hash = '';
  return url.href;
}

export function selectHarInput(harData: unknown, targetUrl: string): CliInput {
  const root = requireRecord(harData, 'HAR file');
  const log = requireRecord(root.log, 'HAR log');
  const entriesValue: unknown = log.entries;
  if (!Array.isArray(entriesValue)) throw new Error('HAR log requires an entries array.');
  const entries: unknown[] = entriesValue;
  const wantedUrl = normalizeMatchUrl(targetUrl);
  const matches = entries.filter((entryValue: unknown) => {
    const entry = requireRecord(entryValue, 'HAR entry');
    const request = requireRecord(entry.request, 'HAR request');
    return typeof request.url === 'string' && normalizeMatchUrl(request.url) === wantedUrl;
  });
  const selected = matches[matches.length - 1];
  if (selected === undefined) throw new Error('No HAR response matched the selected URL.');

  const entry = requireRecord(selected, 'HAR entry');
  const request = requireRecord(entry.request, 'HAR request');
  if (typeof request.url !== 'string') throw new Error('Selected HAR request requires a URL.');
  const requestUrl = request.url;
  const response = requireRecord(entry.response, 'HAR response');
  if (typeof response.status !== 'number') throw new Error('HAR response requires a numeric status.');
  const headers = redactHarHeaders(response.headers);
  const hostname = new URL(requestUrl).hostname;
  const cookies = Array.isArray(response.cookies)
    ? response.cookies.map((cookieValue) => {
      const cookie = requireRecord(cookieValue, 'HAR response cookie');
      const expiry = typeof cookie.expires === 'string' ? Date.parse(cookie.expires) : Number.NaN;
      return normalizeCookie({
        name: cookie.name,
        domain: cookie.domain,
        path: cookie.path,
        secure: cookie.secure,
        httpOnly: cookie.httpOnly,
        sameSite: typeof cookie.sameSite === 'string' ? cookie.sameSite.toLowerCase() : '',
        session: !Number.isFinite(expiry),
        expiresAt: Number.isFinite(expiry) ? expiry : null,
        partitioned: false,
        setByJs: false,
        isThirdParty: false,
      }, hostname);
    })
    : [];

  return {
    importSource: typeof log._aculyx === 'object' && log._aculyx !== null &&
      (log._aculyx as Record<string, unknown>).kind === 'sanitized-navigation'
      ? 'imported ACULYX HAR with partial header coverage' : 'imported HAR',
    url: requestUrl,
    status: response.status,
    headers,
    cookies,
  };
}

function requireRecord(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error(`${label} must be a JSON object.`);
  }
  return value as Record<string, unknown>;
}

function normalizeCookie(value: unknown, pageHostname: string): CookieRecord {
  const cookie = requireRecord(value, 'Each cookie');
  if ('value' in cookie) {
    throw new Error('Cookie values are not accepted. Supply attributes only.');
  }
  if (typeof cookie.name !== 'string' || cookie.name.length === 0) {
    throw new Error('Each cookie requires a non-empty name.');
  }
  if (cookie.domain !== undefined && typeof cookie.domain !== 'string') {
    throw new Error(`Cookie ${cookie.name} has an invalid domain.`);
  }
  const sameSite = cookie.sameSite;
  if (sameSite !== undefined && sameSite !== '' && sameSite !== 'strict' && sameSite !== 'lax' && sameSite !== 'none') {
    throw new Error(`Cookie ${cookie.name} has an invalid sameSite value.`);
  }

  return {
    name: cookie.name,
    domain: typeof cookie.domain === 'string' ? cookie.domain : pageHostname,
    domainAttributePresent: typeof cookie.domainAttributePresent === 'boolean' ? cookie.domainAttributePresent : null,
    path: typeof cookie.path === 'string' ? cookie.path : '/',
    secure: cookie.secure === true,
    httpOnly: cookie.httpOnly === true,
    sameSite: sameSite === 'strict' || sameSite === 'lax' || sameSite === 'none' ? sameSite : '',
    session: cookie.session === true,
    expiresAt: typeof cookie.expiresAt === 'number' ? cookie.expiresAt : null,
    partitioned: cookie.partitioned === true,
    setByJs: typeof cookie.setByJs === 'boolean' ? cookie.setByJs : null,
    isThirdParty: cookie.isThirdParty === true,
  };
}

function validateInput(input: CliInput): { url: URL; status: number; headers: Record<string, string>; cookies: CookieRecord[] } {
  const url = new URL(input.url);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('Only http:// and https:// targets can be audited.');
  }
  const status = input.status ?? 200;
  if (!Number.isInteger(status) || status < 100 || status > 599) {
    throw new Error('status must be an HTTP status code from 100 to 599.');
  }
  if (typeof input.headers !== 'object' || input.headers === null || Array.isArray(input.headers)) {
    throw new Error('headers must be a JSON object of header names to string values.');
  }

  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(input.headers)) {
    if (typeof value !== 'string') throw new Error(`Header ${name} must have a string value.`);
    const lower = name.trim().toLowerCase();
    headers[lower] = safeHeaderValue(lower, value);
  }
  if (!Array.isArray(input.cookies ?? [])) throw new Error('cookies must be an array of cookie attributes.');
  const cookies = (input.cookies ?? []).map((cookie) => normalizeCookie(cookie, url.hostname));
  return { url, status, headers, cookies };
}

export function buildCliReport(input: CliInput): CliReport {
  const validated = validateInput(input);
  // Match HAR entries with the exact URL first. Everything downstream uses the same masked location.
  const reportUrl = maskLocation(validated.url.href);
  if (input.importSource === 'imported ACULYX HAR with partial header coverage') {
    return {
      importSource: input.importSource, freshCapture: false, generatedAt: new Date().toISOString(), target: reportUrl,
      score: null, grade: null, qualityScore: null, qualityGrade: null, scoreVersion: SCORE_VERSION,
      scoreBreakdown: [], findings: [], subdomainTrust: null,
    };
  }
  const rawHeaders = Object.entries(validated.headers).map(([name, value]) => ({
    name,
    value: name === 'set-cookie' ? '[redacted]' : value,
  }));
  const hop: Hop = {
    requestId: 'cli',
    url: reportUrl,
    status: validated.status,
    headers: validated.headers,
    rawHeaders,
    fromCache: false,
    isHstsUpgrade: false,
    capturedAt: 'onResponseStarted',
    headersDiffer: false,
    timestamp: Date.now(),
    redirectCount: 0,
  };
  const result = runRules({
    hops: [hop],
    cookies: validated.cookies,
    origin: validated.url.origin,
    cookieSettings: { alwaysSensitive: [], alwaysIgnore: [] }
  });

  return {
    ...(input.importSource === 'imported HAR' ? { importSource: input.importSource, freshCapture: false as const } : {}),
    generatedAt: new Date().toISOString(),
    target: reportUrl,
    score: result.score,
    grade: result.grade,
    qualityScore: result.qualityScore,
    qualityGrade: result.qualityGrade,
    scoreVersion: result.scoreVersion,
    scoreBreakdown: result.breakdown,
    findings: result.findings.map((finding) => {
      const fix = ruleFixes[finding.ruleId];
      const clean = sanitizeFindingForExport(finding);
      return fix ? { ...clean, fix } : clean;
    }),
    subdomainTrust: sanitizeTrustForExport(result.subdomainTrust),
    metadata: {
      schemaVersion: '2',
      rulesetVersion: result.scoreVersion,
      captureScope: 'document',
      coverageHopsExpected: 1,
      coverageHopsCaptured: 1,
    },
  };
}

export function formatMarkdown(report: CliReport): string {
  if (report.score === null) {
    return [`# ACULYX capture: ${report.target}`, '', 'Imported from an ACULYX export with partial header coverage.',
      '', 'Security assessment unavailable because the export omits headers and cookies.', ''].join('\n');
  }
  const lines = [
    `# ACULYX audit: ${report.target}`,
    '',
    ...(report.importSource ? [report.importSource, ''] : []),
    `**Grade:** ${report.grade}  `,
    `**Score:** ${report.score}/100  `,
    `**Configuration quality:** ${report.qualityGrade} (${report.qualityScore}/100)  `,
    `**Generated:** ${report.generatedAt}`,
    '',
    `## Findings (${report.findings.length})`,
  ];

  if (report.findings.length === 0) lines.push('', 'No findings were produced.');
  for (const finding of report.findings) {
    lines.push('', `### [${finding.severity.toUpperCase()}] ${finding.title}`, '', `- Rule: ${finding.ruleId}`);
    if (finding.evidence.length > 0) lines.push(`- Evidence: ${finding.evidence}`);
    lines.push(`- Recommendation: ${finding.recommendation}`);
    const fix = finding.fix;
    if (fix !== undefined) {
      lines.push('', `**Suggested fix:** ${fix.summary}`);
      if (fix.snippet !== undefined && fix.snippet.length > 0) lines.push('', '```text', fix.snippet, '```');
      if (fix.note !== undefined && fix.note.length > 0) lines.push('', `> ${fix.note}`);
    }
  }

  lines.push('', '> Fix snippets are examples and require manual review; no files are modified.');
  return `${lines.join('\n')}\n`;
}

export function computeFindingFingerprint(finding: Finding, target: string): string {
  return createHash('sha256')
    .update(`${finding.ruleId}:${finding.sourceUrl ?? target}:${finding.title}`)
    .digest('hex');
}

export function formatSarif(report: CliReport): SarifLog {
  const rules = new Map<string, Finding>();
  for (const finding of report.findings) {
    if (!rules.has(finding.ruleId)) rules.set(finding.ruleId, finding);
  }
  const ruleList = [...rules.entries()];
  const ruleIndexes = new Map(ruleList.map(([ruleId], index) => [ruleId, index]));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'ACULYX',
          version: packageInfo.version,
          informationUri: 'https://github.com/Gone27/ACULYX',
          rules: ruleList.map(([ruleId, finding]) => ({
            id: ruleId,
            name: ruleId,
            shortDescription: { text: finding.title },
            fullDescription: { text: finding.impact ?? finding.recommendation },
            helpUri: finding.reference,
            properties: { category: finding.category },
          })),
        },
      },
      results: report.findings.map((finding) => ({
        ruleId: finding.ruleId,
        ruleIndex: ruleIndexes.get(finding.ruleId),
        level: finding.severity === 'critical' || finding.severity === 'high'
          ? 'error'
          : finding.severity === 'medium'
            ? 'warning'
            : 'note',
        message: { text: `${finding.title}\n${finding.recommendation}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: finding.sourceUrl ?? report.target } } }],
        partialFingerprints: {
          primaryLocationLineHash: computeFindingFingerprint(finding, report.target),
        },
        properties: {
          evidence: finding.evidence,
          impact: finding.impact,
          category: finding.category,
          confidence: finding.confidence ?? 'deterministic',
          provenance: finding.provenance,
          outcome: finding.outcome,
          scoreVersion: report.scoreVersion,
        },
      })),
      properties: {
        ...(report.importSource ? { importSource: report.importSource, freshCapture: false as const } : {}),
        target: report.target,
        score: report.score,
        grade: report.grade,
        qualityScore: report.qualityScore,
        qualityGrade: report.qualityGrade,
        scoreVersion: report.scoreVersion,
      },
    }],
  };
}

export interface FindingDiff {
  target: string;
  baselineDate?: string | undefined;
  currentDate: string;
  baselineScore?: number | undefined;
  currentScore: number;
  scoreDelta?: number | undefined;
  regressions: Finding[];
  fixes: Finding[];
  unchanged: Finding[];
  changed: Array<{ before: Finding; after: Finding }>;
  warnings?: string[];
}

export function computeFindingDiff(baselineReport: CliReport, currentReport: CliReport): FindingDiff {
  if (baselineReport.score === null || currentReport.score === null) {
    throw new Error('A regression comparison requires two scored reports with sufficient header coverage.');
  }
  const fullKey = (f: Finding) => `${f.ruleId}::${f.sourceUrl ?? ''}::${(f.evidence ?? '').slice(0, 80)}`;
  const ruleKey = (f: Finding) => `${f.ruleId}::${f.sourceUrl ?? ''}`;

  const remainingBaseline = [...baselineReport.findings];
  const remainingCurrent = [...currentReport.findings];

  const regressions: Finding[] = [];
  const unchanged: Finding[] = [];
  const fixes: Finding[] = [];
  const changed: Array<{ before: Finding; after: Finding }> = [];

  // 1. Exact matches (same identity & severity)
  for (let i = remainingCurrent.length - 1; i >= 0; i--) {
    const curr = remainingCurrent[i];
    if (curr === undefined) continue;
    const matchIdx = remainingBaseline.findIndex(
      (base) => fullKey(base) === fullKey(curr) && base.severity === curr.severity,
    );
    if (matchIdx !== -1) {
      unchanged.push(curr);
      remainingCurrent.splice(i, 1);
      remainingBaseline.splice(matchIdx, 1);
    }
  }

  // 2. Modified matches (same rule and source, but severity or evidence evolved)
  for (let i = remainingCurrent.length - 1; i >= 0; i--) {
    const curr = remainingCurrent[i];
    if (curr === undefined) continue;
    const matchIdx = remainingBaseline.findIndex((base) => ruleKey(base) === ruleKey(curr));
    if (matchIdx !== -1) {
      const before = remainingBaseline[matchIdx];
      if (before !== undefined) {
        changed.push({ before, after: curr });
      }
      remainingCurrent.splice(i, 1);
      remainingBaseline.splice(matchIdx, 1);
    }
  }

  // 3. New findings in current (regressions)
  regressions.push(...remainingCurrent);

  // 4. Resolved findings from baseline (fixes)
  fixes.push(...remainingBaseline);

  const warnings: string[] = [];
  const baseHops = baselineReport.metadata?.coverageHopsCaptured;
  const currHops = currentReport.metadata?.coverageHopsCaptured;
  if (typeof baseHops === 'number' && Number.isSafeInteger(baseHops) && currHops !== undefined && currHops < baseHops) {
    warnings.push(`comparison incomplete (coverage decreased from ${baseHops} to ${currHops})`);
  }

  return {
    target: currentReport.target,
    baselineDate: baselineReport.generatedAt,
    currentDate: currentReport.generatedAt,
    baselineScore: baselineReport.score,
    currentScore: currentReport.score,
    scoreDelta: currentReport.score - baselineReport.score,
    regressions: regressions.map(sanitizeFindingForExport),
    fixes: fixes.map(sanitizeFindingForExport),
    unchanged: unchanged.map(sanitizeFindingForExport),
    changed: changed.map(pair => ({
      before: sanitizeFindingForExport(pair.before), after: sanitizeFindingForExport(pair.after),
    })),
    warnings,
  };
}

export interface AuditBundle {
  importSource?: ImportSource;
  freshCapture?: false;
  bundleVersion: '1.0.0';
  generatedAt: string;
  target: string;
  score: number | null;
  grade: Grade | null;
  qualityScore: number | null;
  qualityGrade: Grade | null;
  scoreVersion: string;
  findings: Array<Finding & { fix?: FixSuggestion }>;
  redactedHeaders: Record<string, string>;
  subdomainTrust: SubdomainTrustAnalysis | null;
  /** SHA-256 content checksum of the canonical representation of all bundle fields. */
  integrityChecksum: string;
  /** Backward-compatible alias for integrityChecksum. */
  integrityHash?: string;
}

export function computeBundleChecksum(payload: Omit<AuditBundle, 'integrityChecksum' | 'integrityHash'>): string {
  const canonicalJson = JSON.stringify(payload, (_key, val: unknown) => {
    if (val !== null && typeof val === 'object' && !Array.isArray(val)) {
      const obj = val as Record<string, unknown>;
      return Object.keys(obj)
        .sort()
        .reduce<Record<string, unknown>>((acc, k) => {
          acc[k] = obj[k];
          return acc;
        }, {});
    }
    return val;
  });
  return createHash('sha256').update(canonicalJson).digest('hex');
}

export function buildAuditBundle(report: CliReport, headers: Record<string, string>): AuditBundle {
  // Only fixed policy values may leave the process. Custom header names and
  // arbitrary values can themselves identify a person or an internal project.
  const cleanHeaders: Record<string, string> = {};
  for (const [rawName, value] of Object.entries(headers)) {
    const name = rawName.trim().toLowerCase();
    if (isPrivateHeader(name)) cleanHeaders[name] = '[redacted]';
    if (name === 'x-frame-options' && /^(?:deny|sameorigin)$/i.test(value)) cleanHeaders[name] = value;
    if (name === 'x-content-type-options' && /^nosniff$/i.test(value)) cleanHeaders[name] = value;
  }

  const payload: Omit<AuditBundle, 'integrityChecksum' | 'integrityHash'> = {
    ...(report.importSource ? { importSource: report.importSource, freshCapture: false as const } : {}),
    bundleVersion: '1.0.0',
    generatedAt: report.generatedAt,
    target: report.target,
    score: report.score,
    grade: report.grade,
    qualityScore: report.qualityScore,
    qualityGrade: report.qualityGrade,
    scoreVersion: report.scoreVersion,
    findings: report.findings.map(item => {
      const finding = sanitizeFindingForExport(item);
      // The only accepted fix text is bundled with the application.
      const fix = Object.hasOwn(ruleFixes, finding.ruleId) ? ruleFixes[finding.ruleId] : undefined;
      return fix && item.fix !== undefined ? { ...finding, fix } : finding;
    }),
    redactedHeaders: cleanHeaders,
    subdomainTrust: report.subdomainTrust ? sanitizeTrustForExport(report.subdomainTrust) : null,
  };
  const integrityChecksum = computeBundleChecksum(payload);

  return {
    ...payload,
    integrityChecksum,
    integrityHash: integrityChecksum,
  };
}

export function verifyAuditBundle(bundle: AuditBundle): boolean {
  const payload: Record<string, unknown> = { ...bundle };
  delete payload.integrityChecksum;
  delete payload.integrityHash;
  const expected = computeBundleChecksum(payload as unknown as Omit<AuditBundle, 'integrityChecksum' | 'integrityHash'>);
  return bundle.integrityChecksum === expected;
}

export function shouldFail(findings: Finding[], failOn: string): boolean {
  const threshold = severityOrder.indexOf(failOn as typeof severityOrder[number]);
  return threshold >= 0 && findings.some((finding) => {
    const findingSeverity = severityOrder.indexOf(finding.severity as typeof severityOrder[number]);
    return findingSeverity >= 0 && findingSeverity <= threshold;
  });
}

export function isPrivateOrReservedIp(rawIp: string): boolean {
  let ip = rawIp.trim().replace(/^\[|\]$/g, '');
  // Normalize IPv4-mapped IPv6, e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1
  const lowerIp = ip.toLowerCase();
  if (lowerIp.startsWith('::ffff:')) {
    const rest = lowerIp.slice(7);
    if (isIPv4(rest)) {
      ip = rest;
    } else {
      const parts = rest.split(':');
      const part0 = parts[0];
      const part1 = parts[1];
      if (parts.length === 2 && part0 !== undefined && part1 !== undefined) {
        const p1 = parseInt(part0, 16);
        const p2 = parseInt(part1, 16);
        if (!Number.isNaN(p1) && !Number.isNaN(p2)) {
          ip = `${(p1 >> 8) & 0xff}.${p1 & 0xff}.${(p2 >> 8) & 0xff}.${p2 & 0xff}`;
        }
      }
    }
  }

  const ipVer = isIP(ip);
  if (ipVer === 4) {
    const parts = ip.split('.').map((p) => Number(p));
    const [a, b] = parts;
    if (a === undefined || b === undefined) return false;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 (Link-local)
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT RFC 6598)
    if (a >= 224) return true; // 224.0.0.0/4 Multicast, reserved, broadcast
    return false;
  }

  if (ipVer === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::' || lower === '0:0:0:0:0:0:0:0') return true; // Unspecified
    if (lower === '::1') return true; // Loopback
    // Unique local (fc00::/7 -> fc or fd)
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
    // Link-local (fe80::/10)
    if (/^fe[89ab]/i.test(lower)) return true;
    // Multicast (ff00::/8)
    if (lower.startsWith('ff')) return true;
    return false;
  }

  return false;
}

export function isPrivateOrLocalHost(hostname: string): boolean {
  const host = hostname.toLowerCase().trim().replace(/^\[|\]$/g, '');
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === 'metadata.google.internal' ||
    host === 'instance-data' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.lan') ||
    host.endsWith('.home.arpa') ||
    host === 'localtest.me' ||
    host.endsWith('.localtest.me') ||
    host.endsWith('.nip.io') ||
    host.endsWith('.sslip.io')
  ) {
    return true;
  }

  // Check if it's an IP directly (or an unbracketed IPv6 literal like ::1, ::ffff:7f00:1)
  if (isPrivateOrReservedIp(host)) {
    return true;
  }

  // Check if hostname contains :: (e.g. unbracketed IPv6)
  if (host.includes(':') && isPrivateOrReservedIp(host)) {
    return true;
  }

  return false;
}

export async function validateHostForSsrf(hostname: string, allowPrivate: boolean): Promise<void> {
  if (allowPrivate) return;
  if (isPrivateOrLocalHost(hostname)) {
    throw new Error(
      `SSRF Protection: Access to private or local network target (${hostname}) is blocked. Pass --allow-private-ips to permit local development auditing.`
    );
  }

  // Perform DNS resolution to prevent DNS rebinding attacks on domain names
  const cleanHost = hostname.trim().replace(/^\[|\]$/g, '');
  if (isIP(cleanHost) === 0) {
    try {
      const records = await lookup(cleanHost, { all: true });
      for (const rec of records) {
        if (isPrivateOrReservedIp(rec.address)) {
          throw new Error(
            `SSRF Protection: Target host "${cleanHost}" resolves to private or reserved IP address (${rec.address}). Request blocked.`
          );
        }
      }
    } catch (err: unknown) {
      if (err instanceof Error && err.message.startsWith('SSRF Protection:')) {
        throw err;
      }
      // If DNS resolution fails, allow fetch to produce standard network error
    }
  }
}

export type DnsLookupFn = (
  hostname: string,
  options: { all: true },
  callback: (err: NodeJS.ErrnoException | null, addresses: dns.LookupAddress[]) => void
) => void;

export function createPinnedLookup(
  allowPrivate: boolean,
  lookupFn: DnsLookupFn = (h, opts, cb) => dns.lookup(h, opts, cb)
) {
  return (
    hostname: string,
    options: dns.LookupOptions | number,
    callback: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void
  ): void => {
    const isAll = typeof options === 'object' && options !== null && options.all === true;
    if (!allowPrivate && isPrivateOrLocalHost(hostname)) {
      callback(
        new Error(
          `SSRF Protection: Access to private or local network target (${hostname}) is blocked. Pass --allow-private-ips to permit local development auditing.`
        ),
        ''
      );
      return;
    }

    const cleanHost = hostname.trim().replace(/^\[|\]$/g, '');
    const ipVer = isIP(cleanHost);
    if (ipVer !== 0) {
      if (!allowPrivate && isPrivateOrReservedIp(cleanHost)) {
        callback(
          new Error(
            `SSRF Protection: Target IP "${cleanHost}" is a private or reserved address. Request blocked.`
          ),
          ''
        );
        return;
      }
      if (isAll) {
        callback(null, [{ address: cleanHost, family: ipVer }]);
      } else {
        callback(null, cleanHost, ipVer);
      }
      return;
    }

    lookupFn(cleanHost, { all: true }, (err, addresses) => {
      if (err) {
        callback(err, '');
        return;
      }
      if (!Array.isArray(addresses) || addresses.length === 0) {
        callback(new Error(`SSRF Protection: Unable to resolve host "${cleanHost}".`), '');
        return;
      }

      if (!allowPrivate) {
        for (const addr of addresses) {
          if (isPrivateOrReservedIp(addr.address)) {
            callback(
              new Error(
                `SSRF Protection: Target host "${cleanHost}" resolves to private or reserved IP address (${addr.address}). Request blocked.`
              ),
              ''
            );
            return;
          }
        }
      }

      const chosen = addresses[0];
      if (chosen === undefined) {
        callback(new Error(`SSRF Protection: Unable to resolve host "${cleanHost}".`), '');
        return;
      }
      if (isAll) {
        callback(null, [chosen]);
      } else {
        callback(null, chosen.address, chosen.family);
      }
    });
  };
}

function singleFetch(
  url: URL,
  httpAgent: http.Agent,
  httpsAgent: https.Agent,
  timeoutMs: number
): Promise<{ status: number; headers: Record<string, string>; location?: string | undefined }> {
  return new Promise((resolvePromise, rejectPromise) => {
    const isHttps = url.protocol === 'https:';
    const client = isHttps ? https : http;
    const agent = isHttps ? httpsAgent : httpAgent;

    const req = client.request(
      url,
      {
        method: 'GET',
        agent,
        headers: {
          'User-Agent': `ACULYX/${packageInfo.version} (CLI Security Scanner)`,
          'Accept': '*/*',
        },
      },
      (res) => {
        const rawHeaders = res.rawHeaders;
        const headers: Record<string, string> = {};
        for (let i = 0; i < rawHeaders.length; i += 2) {
          const name = rawHeaders[i]?.toLowerCase() ?? '';
          const val = rawHeaders[i + 1] ?? '';
          if (!name) continue;
          if (name === 'set-cookie' || name === 'authorization' || name === 'proxy-authorization') {
            headers[name] = '[redacted]';
          } else {
            headers[name] = headers[name] !== undefined ? `${headers[name]}, ${val}` : val;
          }
        }
        const location = typeof res.headers.location === 'string' ? res.headers.location : undefined;
        res.resume();
        resolvePromise({
          status: res.statusCode ?? 0,
          headers,
          location,
        });
      }
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`Request timed out after ${timeoutMs}ms.`));
    });

    req.on('error', (err) => {
      rejectPromise(err);
    });

    req.end();
  });
}

export async function safeFetchTarget(
  targetUrl: URL,
  options?: {
    allowPrivateIps?: boolean | undefined;
    maxRedirects?: number | undefined;
    lookupFn?: DnsLookupFn | undefined;
  },
): Promise<{ url: string; status: number; headers: Record<string, string> }> {
  const allowPrivate = options?.allowPrivateIps ?? false;
  const maxRedirects = options?.maxRedirects ?? 5;
  const pinnedLookup = createPinnedLookup(allowPrivate, options?.lookupFn);
  const httpAgent = new http.Agent({ lookup: pinnedLookup, keepAlive: false });
  const httpsAgent = new https.Agent({ lookup: pinnedLookup, keepAlive: false });

  let currentUrl = targetUrl;
  let redirectCount = 0;
  let finalStatus = 0;
  let finalHeaders: Record<string, string> = {};

  try {
    while (true) {
      await validateHostForSsrf(currentUrl.hostname, allowPrivate);

      const res = await singleFetch(currentUrl, httpAgent, httpsAgent, 15_000);
      finalStatus = res.status;
      finalHeaders = res.headers;

      if ([301, 302, 303, 307, 308].includes(res.status)) {
        const location = res.location;
        if (location === undefined || location.length === 0) break;

        redirectCount++;
        if (redirectCount > maxRedirects) {
          throw new Error(`Exceeded maximum redirect limit of ${maxRedirects}.`);
        }

        currentUrl = new URL(location, currentUrl);
        if (currentUrl.protocol !== 'http:' && currentUrl.protocol !== 'https:') {
          throw new Error(`Disallowed redirect protocol: ${currentUrl.protocol}`);
        }
        continue;
      }
      break;
    }
  } finally {
    httpAgent.destroy();
    httpsAgent.destroy();
  }

  return {
    url: currentUrl.href,
    status: finalStatus,
    headers: finalHeaders,
  };
}

interface CliOptions {
  input?: string | undefined;
  har?: string | undefined;
  url?: string | undefined;
  diff?: string | undefined;
  bundle: boolean;
  format: 'json' | 'markdown' | 'sarif';
  failOn: string;
  allowPrivateIps: boolean;
  help: boolean;
  version: boolean;
}

function parseArguments(args: string[]): CliOptions {
  const options: CliOptions = {
    bundle: false,
    format: 'json',
    failOn: 'high',
    allowPrivateIps: false,
    help: false,
    version: false,
  };
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    if (argument === '--help' || argument === '-h') options.help = true;
    else if (argument === '--version' || argument === '-v') options.version = true;
    else if (argument === '--bundle') options.bundle = true;
    else if (argument === '--allow-private-ips') options.allowPrivateIps = true;
    else if (
      argument === '--input' ||
      argument === '--har' ||
      argument === '--url' ||
      argument === '--diff' ||
      argument === '--format' ||
      argument === '--fail-on'
    ) {
      const value = args[index + 1];
      if (value === undefined || value.length === 0 || value.startsWith('--')) throw new Error(`${argument} requires a value.`);
      index += 1;
      if (argument === '--input') options.input = value;
      else if (argument === '--har') options.har = value;
      else if (argument === '--url') options.url = value;
      else if (argument === '--diff') options.diff = value;
      else if (argument === '--format') {
        if (value !== 'json' && value !== 'markdown' && value !== 'sarif') throw new Error('--format must be json, markdown, or sarif.');
        options.format = value;
      } else options.failOn = value;
    } else {
      throw new Error(`Unknown argument: ${argument}`);
    }
  }
  return options;
}

async function loadInput(options: { input?: string | undefined; har?: string | undefined; url?: string | undefined; allowPrivateIps?: boolean }): Promise<CliInput> {
  if (options.input !== undefined) {
    const parsed: unknown = JSON.parse(await readFile(resolve(options.input), 'utf8'));
    const input = requireRecord(parsed, 'Input file');
    if (typeof input.url !== 'string') throw new Error('Input JSON requires a url string.');
    if (input.status !== undefined && typeof input.status !== 'number') throw new Error('Input status must be a number.');
    if (typeof input.headers !== 'object' || input.headers === null || Array.isArray(input.headers)) {
      throw new Error('Input JSON requires a headers object.');
    }
    return input as unknown as CliInput;
  }

  if (options.har !== undefined) {
    if (options.url === undefined) throw new Error('--har requires --url to select the captured request to audit.');
    const parsed: unknown = JSON.parse(await readFile(resolve(options.har), 'utf8'));
    return selectHarInput(parsed, options.url);
  }

  if (options.url === undefined) throw new Error('Provide exactly one of --url or --input.');
  const target = new URL(options.url);
  if (target.protocol !== 'http:' && target.protocol !== 'https:') {
    throw new Error('Only http:// and https:// targets can be audited.');
  }
  const fetched = await safeFetchTarget(target, { allowPrivateIps: options.allowPrivateIps });
  return { url: fetched.url, status: fetched.status, headers: fetched.headers, cookies: [] };
}

const usage = `ACULYX CLI v${packageInfo.version}
Header & Cookie Security Checker

Usage:
  npm run aculyx -- --url https://example.com [--allow-private-ips] [--format json|markdown|sarif] [--fail-on critical|high|medium|low|info|never]
  npm run aculyx -- --input audit.json [--format json|markdown|sarif] [--fail-on ...]
  npm run aculyx -- --har capture.har --url https://example.com/path [--format json|markdown|sarif] [--fail-on ...]
  npm run aculyx -- --input current.json --diff baseline.json [--format json|markdown]
  npm run aculyx -- --input audit.json --bundle
  npm run aculyx -- --version

Legacy alias:
  npm run seccheck -- [args]

Input JSON: { "url": "https://example.com", "status": 200, "headers": {}, "cookies": [] }
URL mode makes one explicit HTTP request and follows redirects. Private/local IPs are blocked by default for SSRF protection; use --allow-private-ips for local development. JSON and HAR input modes are offline; HAR mode selects the most recent exact URL match.
Cookie inputs must contain attributes only; cookie values are rejected.\n`;
const helpExitCodes = `Exit codes:
  0  No finding met --fail-on (or in --diff mode, no new regression met --fail-on).
  1  At least one finding met or exceeded --fail-on.
  2  Invalid arguments/input or a scan error.
Default --fail-on is high, so critical and high findings return 1.\n`;

async function main(args: string[]): Promise<void> {
  const options = parseArguments(args);
  if (options.version) {
    process.stdout.write(`ACULYX CLI v${packageInfo.version}\n`);
    return;
  }
  if (options.help) {
    process.stdout.write(`${usage}\n${helpExitCodes}`);
    return;
  }
  const hasInput = options.input !== undefined;
  const hasHar = options.har !== undefined;
  const hasUrl = options.url !== undefined;
  if (hasInput && hasHar) throw new Error('Choose either --input or --har, not both.');
  if (hasHar && !hasUrl) throw new Error('--har requires --url to select the captured request to audit.');
  if (hasInput === hasUrl) throw new Error('Provide exactly one of --url or --input.');
  const validFailureLevels: readonly string[] = [...severityOrder, 'never'];
  if (!validFailureLevels.includes(options.failOn)) {
    throw new Error('--fail-on must be critical, high, medium, low, info, or never.');
  }

  const rawInput = await loadInput(options);
  const report = buildCliReport(rawInput);

  if (report.score === null && options.failOn !== 'never') process.exitCode = 2;

  if (options.bundle) {
    const bundle = buildAuditBundle(report, rawInput.headers);
    process.stdout.write(`${JSON.stringify(bundle, null, 2)}\n`);
    return;
  }

  if (options.diff !== undefined) {
    const baselineParsed: unknown = JSON.parse(await readFile(resolve(options.diff), 'utf8'));
    const baselineReport = requireRecord(baselineParsed, 'Baseline report') as unknown as CliReport;
    if (!Array.isArray(baselineReport.findings) || !Number.isFinite(baselineReport.score) ||
        typeof baselineReport.generatedAt !== 'string' || !Number.isFinite(Date.parse(baselineReport.generatedAt))) {
      throw new Error('Invalid baseline report.');
    }
    const diff = computeFindingDiff(baselineReport, report);
    diff.baselineDate = new Date(baselineReport.generatedAt).toISOString();
    if (options.format === 'markdown') {
      const md = [
        `# ACULYX Regression Diff: ${diff.target}`,
        '',
        `**Baseline Score:** ${diff.baselineScore ?? 'N/A'} -> **Current Score:** ${diff.currentScore} (Delta: ${diff.scoreDelta ?? 0})`,
        '',
        `## Regressions (New Findings): ${diff.regressions.length}`,
        ...(diff.regressions.length === 0 ? ['No new regressions detected.'] : diff.regressions.map((f) => `- [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.title}`)),
        '',
        `## Resolved (Fixed Findings): ${diff.fixes.length}`,
        ...(diff.fixes.length === 0 ? ['No previously flagged findings were resolved.'] : diff.fixes.map((f) => `- [FIXED] ${f.ruleId}: ${f.title}`)),
        '',
        ...(diff.changed.length > 0 ? [
          `## Modified Findings: ${diff.changed.length}`,
          ...diff.changed.map((c) => `- [${c.before.severity.toUpperCase()} -> ${c.after.severity.toUpperCase()}] ${c.after.ruleId}: ${c.after.title}`),
          '',
        ] : []),
        `## Persistent Findings: ${diff.unchanged.length}`,
      ];
      if (diff.warnings && diff.warnings.length > 0) {
        md.splice(2, 0, '', ...diff.warnings.map(w => `> [!WARNING]\n> ${w}`));
      }
      process.stdout.write(`${md.join('\n')}\n`);
    } else {
      process.stdout.write(`${JSON.stringify(diff, null, 2)}\n`);
    }
    if (shouldFail(diff.regressions, options.failOn)) process.exitCode = 1;
    return;
  }

  const output = options.format === 'sarif'
    ? formatSarif(report)
    : options.format === 'markdown'
      ? formatMarkdown(report)
      : report;
  process.stdout.write(typeof output === 'string' ? output : `${JSON.stringify(output, null, 2)}\n`);

  if (shouldFail(report.findings, options.failOn)) process.exitCode = 1;
}

// Native error messages may quote input lines, filenames, hostnames or arguments.
export function cliErrorMessage(error: unknown): string {
  if (error instanceof SyntaxError) return 'Invalid JSON. Check the input file.';
  if (error instanceof Error) {
    if (error.message.startsWith('SSRF Protection:')) return 'Network policy blocked this destination.';
    if (error.message.startsWith('Unknown argument:')) return 'Unknown argument. Check --help.';
    if ('code' in error && ['ENOENT', 'EACCES', 'EPERM', 'EISDIR'].includes(String(error.code))) {
      return 'Could not read a local file. Check its path and permissions.';
    }
    if (/^--(url|har|input|diff|fail-on|format) requires a value\.$/.test(error.message)) return error.message;
    if ([
      'Invalid baseline report.',
      'Provide exactly one of --url or --input.',
      'Choose either --input or --har, not both.',
      'Input JSON requires a url string.',
      'Input JSON requires a headers object.',
      'No HAR response matched the selected URL.',
      'Cookie values are not accepted. Supply attributes only.',
      '--format must be json, markdown, or sarif.',
      '--fail-on must be critical, high, medium, low, info, or never.',
      '--har requires --url to select the captured request to audit.',
      'Only http:// and https:// targets can be audited.',
    ].includes(error.message)) return error.message;
  }
  return 'Unable to complete this request. Check the input and options with --help.';
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  void main(process.argv.slice(2)).catch((error: unknown) => {
    process.stderr.write(`ACULYX CLI: ${cliErrorMessage(error)}\n`);
    process.exitCode = 2;
  });
}
