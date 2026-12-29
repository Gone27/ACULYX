import {
  MEDIA_LIMITS, MEDIA_SPEC_VERSION, MEDIA_UNSUPPORTED_SOURCES, VALID_MEDIA_OBSERVED_VIA,
  type MediaCoverageSummary, type MediaObservedVia, type MediaQuotaBucket,
} from '../media-contracts';
import { isCleanClipboardLocation } from '../../shared/reporting/clipboard';
import { readExplanation } from '../explanation';
import { normalizeLeadFamily, type Lead } from '../types';
import type { ScopeProfile, ScopeRule } from '../../shared/scope/contracts';
import {
  maskSecret,
  maskLocation,
  sha256Hex,
  sanitizeEvidenceExcerpt,
  isExcerptDisallowedLead,
  MAX_EVIDENCE_EXCERPT_CHARS,
} from '../sieve/mask';
import { redactAllSecrets } from '../../shared/reporting/report-builder';
import { sanitizeFacts, sanitizeVerdict } from '../verify/sanitize';
import { sanitizeCredentialCheck } from '../store/lead-store';
import { sanitizeMediaObservation } from '../store/media-store';

const VALID_TIERS = new Set<string>(['observed', 'strong', 'weak', 'whisper']);
const VALID_POTENTIALS = new Set<string>(['critical', 'high', 'medium', 'low', 'info']);
const VALID_SENSORS = new Set<string>(['S1', 'S2', 'S3', 'S4', 'S5']);
const VALID_SCOPES = new Set<string>(['in-scope', 'out-of-scope', 'unknown']);
const VALID_TRIAGE_STATES = new Set<string>(['open', 'triaged', 'false_positive', 'resolved']);

export interface ExtendedScopeRule extends ScopeRule {
  effect: 'in-scope' | 'out-of-scope';
}

export interface ExtendedScopeProfile extends Omit<ScopeProfile, 'rules'> {
  rules: ExtendedScopeRule[];
}

interface H1ScopeItem {
  asset_identifier?: string;
  target?: string;
  uri?: string;
  instruction?: string;
  eligible_for_bounty?: boolean;
}

interface H1ScopeData {
  program?: string;
  name?: string;
  structured_scopes?: H1ScopeItem[];
  targets?: H1ScopeItem[];
}

/**
 * Parses HackerOne structured scope JSON.
 */
export function parseHackerOneScope(jsonStr: string): ExtendedScopeProfile {
  const data = JSON.parse(jsonStr) as H1ScopeData;
  const progName = typeof data.program === 'string' && data.program.length > 0 ? data.program : (typeof data.name === 'string' && data.name.length > 0 ? data.name : 'HackerOne Program');
  const rawScopes = Array.isArray(data.structured_scopes) ? data.structured_scopes : (Array.isArray(data.targets) ? data.targets : []);

  const rules: ExtendedScopeRule[] = rawScopes.map((item: H1ScopeItem) => {
    const rawPattern = typeof item.asset_identifier === 'string' && item.asset_identifier.length > 0
      ? item.asset_identifier
      : (typeof item.target === 'string' && item.target.length > 0
        ? item.target
        : (typeof item.uri === 'string' && item.uri.length > 0 ? item.uri : ''));
    const instruction = typeof item.instruction === 'string' ? item.instruction.toLowerCase() : '';
    const isOut =
      item.eligible_for_bounty === false ||
      instruction.includes('do not test') ||
      instruction.includes('out of scope');

    const rule: ExtendedScopeRule = {
      pattern: rawPattern,
      type: isOut ? 'exclude' : 'include',
      effect: isOut ? 'out-of-scope' : 'in-scope',
    };
    if (typeof item.instruction === 'string' && item.instruction.length > 0) {
      rule.description = item.instruction;
    }
    return rule;
  });

  return {
    id: `h1-${Date.now()}`,
    name: progName,
    rules,
    lastReviewed: Date.now(),
  };
}

interface BugcrowdTarget {
  uri?: string;
  target?: string;
  category?: string;
  in_scope?: boolean;
}

interface BugcrowdScopeData {
  name?: string;
  targets?: BugcrowdTarget[];
}

/**
 * Parses Bugcrowd target scope JSON.
 */
export function parseBugcrowdScope(jsonStr: string): ExtendedScopeProfile {
  const data = JSON.parse(jsonStr) as BugcrowdScopeData;
  const progName = typeof data.name === 'string' && data.name.length > 0 ? data.name : 'Bugcrowd Program';
  const rawTargets = Array.isArray(data.targets) ? data.targets : [];

  const rules: ExtendedScopeRule[] = rawTargets.map((item: BugcrowdTarget) => {
    let rawPattern = typeof item.uri === 'string' && item.uri.length > 0 ? item.uri : (typeof item.target === 'string' && item.target.length > 0 ? item.target : '');
    // Strip scheme for wildcard or host pattern matching
    rawPattern = rawPattern.replace(/^https?:\/\//i, '');

    const isOut = item.category === 'out_of_scope' || item.in_scope === false;

    const rule: ExtendedScopeRule = {
      pattern: rawPattern,
      type: isOut ? 'exclude' : 'include',
      effect: isOut ? 'out-of-scope' : 'in-scope',
    };
    if (typeof item.category === 'string' && item.category.length > 0) {
      rule.description = item.category;
    }
    return rule;
  });

  return {
    id: `bc-${Date.now()}`,
    name: progName,
    rules,
    lastReviewed: Date.now(),
  };
}

interface IntigritiDomain {
  endpoint?: string;
  domain?: string;
  inScope?: boolean;
  in_scope?: boolean;
  type?: string;
}

interface IntigritiScopeData {
  companyName?: string;
  name?: string;
  domains?: IntigritiDomain[];
  targets?: IntigritiDomain[];
}

/**
 * Parses Intigriti scope JSON.
 */
export function parseIntigritiScope(jsonStr: string): ExtendedScopeProfile {
  const data = JSON.parse(jsonStr) as IntigritiScopeData;
  const progName = typeof data.companyName === 'string' && data.companyName.length > 0
    ? data.companyName
    : (typeof data.name === 'string' && data.name.length > 0 ? data.name : 'Intigriti Program');
  const rawDomains = Array.isArray(data.domains) ? data.domains : (Array.isArray(data.targets) ? data.targets : []);

  const rules: ExtendedScopeRule[] = rawDomains.map((item: IntigritiDomain) => {
    let rawPattern = typeof item.endpoint === 'string' && item.endpoint.length > 0 ? item.endpoint : (typeof item.domain === 'string' && item.domain.length > 0 ? item.domain : '');
    rawPattern = rawPattern.replace(/^https?:\/\//i, '');

    const isIn = item.inScope === true || item.in_scope === true;

    const rule: ExtendedScopeRule = {
      pattern: rawPattern,
      type: isIn ? 'include' : 'exclude',
      effect: isIn ? 'in-scope' : 'out-of-scope',
    };
    if (typeof item.type === 'string' && item.type.length > 0) {
      rule.description = item.type;
    }
    return rule;
  });

  return {
    id: `intigriti-${Date.now()}`,
    name: progName,
    rules,
    lastReviewed: Date.now(),
  };
}

/**
 * Generates deduped name-only wordlist from discovered parameters and endpoints.
 */
export function generateNameOnlyWordlist(params: string[], endpoints: string[]): string {
  const uniqueNames = new Set<string>();

  for (const name of generateObservedParameterWordlist(params).split('\n')) {
    if (name) uniqueNames.add(name);
  }

  for (const path of generateObservedPathWordlist(endpoints).split('\n')) {
    if (!path) continue;
    for (const segment of path.split(/[/._-]+/)) {
      if (segment.length > 1 && !/^\d+$/.test(segment)) uniqueNames.add(segment);
    }
    uniqueNames.add(path);
  }

  return Array.from(uniqueNames).join('\n');
}

/** ffuf path candidates from already observed endpoints; strips origins, queries, and fragments. */
export function generateObservedPathWordlist(endpoints: string[]): string {
  const paths = new Set<string>();
  for (const endpoint of endpoints) {
    const raw = endpoint.trim();
    if (raw.length === 0 || /[\r\n\x00-\x1f]/.test(raw)) continue;
    let path = '';
    try {
      if (/^https?:\/\//i.test(raw)) {
        path = new URL(raw).pathname;
      } else {
        path = raw.split(/[?#]/, 1)[0] ?? '';
      }
    } catch {
      continue;
    }
    if (!path.startsWith('/') || path.startsWith('//') || path.length > 2048) continue;
    if (!isCleanClipboardLocation('https://export.invalid' + path)) continue;
    paths.add(path);
  }
  return [...paths].sort().join('\n');
}

/** Parameter-name candidates only; rejects values and unexpected syntax. */
export function generateObservedParameterWordlist(params: string[]): string {
  const names = new Set<string>();
  for (const param of params) {
    const name = param.trim();
    if (/^[A-Za-z0-9][A-Za-z0-9._~-]{0,99}$/.test(name) &&
        isCleanClipboardLocation('https://export.invalid/' + name)) names.add(name);
  }
  return [...names].sort().join('\n');
}

/**
 * Sanitizes a single string field for export: strips secrets, tokens, and canaries,
 * and redacts query strings, fragments, and sensitive path tokens.
 */
function sanitizeExportString(raw: string): string {
  if (raw.length === 0) return raw;
  const secretRedacted = redactAllSecrets(raw);
  const locMasked = maskLocation(secretRedacted);
  return locMasked.length > 0 ? locMasked : maskSecret(secretRedacted);
}

function sanitizeReportLead(lead: Lead): Lead {
  const id = sanitizeExportString(typeof lead.id === 'string' ? lead.id : '');
  const ruleId = sanitizeExportString(typeof lead.ruleId === 'string' ? lead.ruleId : '');
  const title = sanitizeExportString(typeof lead.title === 'string' ? lead.title : '');
  const origin = sanitizeExportString(typeof lead.origin === 'string' ? lead.origin : '');
  const url = maskLocation(typeof lead.url === 'string' && lead.url.length > 0 ? lead.url : '');

  const rawPreview = lead.evidence?.preview;
  const rawLoc = lead.evidence?.location;
  const preview = maskSecret(typeof rawPreview === 'string' && rawPreview.length > 0 ? rawPreview : '');
  const location = maskLocation(typeof rawLoc === 'string' && rawLoc.length > 0 ? rawLoc : '');

  // Sanitize context (free-text; may contain parameter values or canary tokens)
  const rawContext = lead.evidence?.context;
  const sanitizedContext: string | undefined =
    typeof rawContext === 'string' && rawContext.length > 0
      ? sanitizeExportString(rawContext)
      : undefined;

  // Sanitize extractedNames (each name is a potential token)
  const rawNames = lead.evidence?.extractedNames;
  const sanitizedNames: string[] | undefined =
    Array.isArray(rawNames) && rawNames.length > 0
      ? rawNames.map((n) => sanitizeExportString(n))
      : undefined;

  // Sanitize tags, chainIds, needs, doesNotProve, remediation
  const tags = Array.isArray(lead.tags)
    ? lead.tags.map((t) => sanitizeExportString(t))
    : [];

  const chainIds = Array.isArray(lead.chainIds)
    ? lead.chainIds.map((c) => sanitizeExportString(c))
    : undefined;

  const needs = Array.isArray(lead.needs)
    ? lead.needs.map((n) => sanitizeExportString(n))
    : [];

  const doesNotProve = Array.isArray(lead.doesNotProve)
    ? lead.doesNotProve.map((d) => sanitizeExportString(d))
    : [];

  const remediation =
    typeof lead.remediation === 'string' && lead.remediation.length > 0
      ? sanitizeExportString(lead.remediation)
      : undefined;

  const family = normalizeLeadFamily(lead.family).family;
  const tier = VALID_TIERS.has(lead.tier) ? lead.tier : 'whisper';
  const potential = VALID_POTENTIALS.has(lead.potential) ? lead.potential : 'info';
  const sourceSensor = VALID_SENSORS.has(lead.sourceSensor) ? lead.sourceSensor : 'S2';
  const scopeStatus = VALID_SCOPES.has(lead.scopeStatus) ? lead.scopeStatus : 'unknown';
  const confidence = typeof lead.confidence === 'number' && Number.isFinite(lead.confidence)
    ? Math.min(1.0, Math.max(0.0, lead.confidence))
    : 0.8;
  const timestamp = typeof lead.timestamp === 'number' && Number.isFinite(lead.timestamp)
    ? lead.timestamp
    : Date.now();
  const triageState = lead.triageState !== undefined && VALID_TRIAGE_STATES.has(lead.triageState)
    ? lead.triageState
    : undefined;

  const verdict = sanitizeVerdict(lead.verdict);
  const facts = sanitizeFacts(lead.facts);
  const credentialCheck = sanitizeCredentialCheck(lead.credentialCheck);
  const subtype = typeof lead.subtype === 'string' && lead.subtype.length > 0
    ? sanitizeExportString(lead.subtype.slice(0, 64))
    : undefined;
  const resourceClass = typeof lead.resourceClass === 'string' && lead.resourceClass.length > 0
    ? sanitizeExportString(lead.resourceClass.slice(0, 64))
    : undefined;
  // Privacy gate (§16.8/16.9): omit pseudonymous `identity` digest from external exports by default
  const mediaObservation = sanitizeMediaObservation(lead.mediaObservation, { includeIdentity: false });
  const rawExcerpt = lead.evidence?.sanitizedExcerpt;
  const excerptResult =
    !isExcerptDisallowedLead(family, ruleId) &&
    typeof rawExcerpt === 'string' &&
    rawExcerpt.length > 0
      ? sanitizeEvidenceExcerpt(
          rawExcerpt,
          MAX_EVIDENCE_EXCERPT_CHARS,
          lead.evidence?.excerptTruncated === true,
        )
      : undefined;

  return {
    id,
    ruleId,
    family,
    tier,
    potential,
    confidence,
    title,
    needs,
    doesNotProve,
    explain: readExplanation(lead.explain, ruleId),
    evidence: {
      preview,
      location,
      ...(sanitizedContext !== undefined ? { context: sanitizedContext } : {}),
      ...(sanitizedNames !== undefined ? { extractedNames: sanitizedNames } : {}),
      ...(excerptResult !== undefined ? { sanitizedExcerpt: excerptResult.excerpt } : {}),
      ...(excerptResult !== undefined && excerptResult.truncated ? { excerptTruncated: true } : {}),
    },
    tags,
    scopeStatus,
    timestamp,
    origin,
    url,
    sourceSensor,
    ...(chainIds !== undefined ? { chainIds } : {}),
    ...(typeof lead.priority === 'number' && Number.isFinite(lead.priority) ? { priority: lead.priority } : {}),
    ...(typeof lead.novelty === 'boolean' ? { novelty: lead.novelty } : {}),
    ...(typeof lead.pinned === 'boolean' ? { pinned: lead.pinned } : {}),
    ...(triageState !== undefined ? { triageState } : {}),
    ...(remediation !== undefined ? { remediation } : {}),
    ...(verdict !== undefined ? { verdict } : {}),
    ...(facts !== undefined ? { facts } : {}),
    ...(credentialCheck !== undefined ? { credentialCheck } : {}),
    ...(subtype !== undefined ? { subtype } : {}),
    ...(resourceClass !== undefined ? { resourceClass } : {}),
    ...(mediaObservation !== undefined ? { mediaObservation } : {}),
  };
}

// Export bounded numeric fields and known category names only. Never spread incoming IPC data.
export function mediaCoverageReport(coverage: MediaCoverageSummary) {
  const count = (value?: number): number =>
    typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : 0;
  const overflow = coverage.overflow;
  const droppedByClass = Object.fromEntries(Object.keys(MEDIA_LIMITS.quotas).map(key =>
    [key, count(overflow.droppedByClass[key as MediaQuotaBucket])]));
  const collectorDropsBySource = Object.fromEntries(Array.from(VALID_MEDIA_OBSERVED_VIA, key =>
    [key, count(overflow.collectorDropsBySource?.[key as MediaObservedVia])]));
  return {
    schemaVersion: 1, mediaSpecVersion: MEDIA_SPEC_VERSION, access: 'not checked',
    incomplete: overflow.incomplete === true || count(overflow.droppedTotal) > 0,
    attempted: count(overflow.rawAttempted ?? overflow.rawObserved), processed: count(overflow.rawObserved),
    retained: count(overflow.retainedTotal), dropped: count(overflow.droppedTotal),
    droppedByClass, collectorDropsBySource, unsupportedSources: MEDIA_UNSUPPORTED_SOURCES,
    limits: { candidates: MEDIA_LIMITS.maxRawPerDocument, images: MEDIA_LIMITS.rawImageWorkCapPerDocument,
      retained: MEDIA_LIMITS.maxRetainedPerDocument, classQuotas: MEDIA_LIMITS.quotas },
  };
}

export function mediaCoverageText(coverage: MediaCoverageSummary): string {
  const report = mediaCoverageReport(coverage);
  const describeCounts = (counts: Record<string, number>): string => Object.entries(counts)
    .filter(([, value]) => value > 0).map(([key, value]) => key + ' ' + value).join(', ');
  const sources = describeCounts(report.collectorDropsBySource);
  const classes = describeCounts(report.droppedByClass);
  return [
    report.incomplete ? 'Incomplete media coverage' : 'Media inventory',
    report.attempted + ' attempted, ' + report.processed + ' processed, ' + report.retained + ' retained',
    report.dropped + ' dropped' + (classes ? ' (' + classes + ')' : ''),
    sources ? 'Collector drops by source (' + sources + ')' : '',
    'Limits of ' + report.limits.candidates + ' candidates, ' + report.limits.images + ' likely images and ' +
      report.limits.retained + ' retained items per document',
    ...report.unsupportedSources, 'Access not checked',
  ].filter(Boolean).join(' / ');
}

/**
 * Exports leads to a Markdown report without leaking secrets or canaries.
 */
export function formatLeadsReportMarkdown(leads: Lead[], coverage?: MediaCoverageSummary | null): string {
  const sanitized = leads.map(sanitizeReportLead);

  const lines: string[] = [
    '# ACULYX Security Leads Assessment Report',
    ...(coverage?.enabled === true ? ['', mediaCoverageText(coverage)] : []),
    '',
    `Generated on: ${new Date().toISOString()}`,
    `Total leads: ${sanitized.length}`,
    '',
    '---',
    '',
  ];

  for (const lead of sanitized) {
    lines.push(`## [${lead.potential.toUpperCase()} POTENTIAL (HYPOTHESIS)] ${lead.title} (${lead.ruleId})`);
    lines.push(`- **Status**: Lead Hypothesis (Not a verified exploit) | **Family**: ${lead.family} | **Tier**: ${lead.tier} | **Confidence**: ${lead.confidence}`);
    lines.push(`- **Scope Status**: ${lead.scopeStatus}`);
    if (lead.explain) {
      lines.push('- Observed: ' + lead.explain.observed, '- Inference: ' + lead.explain.inferred,
        '- Unverified: ' + lead.explain.notVerified, '- Possible explanations: ' + lead.explain.likelyConfusions,
        '- Manual review: ' + lead.explain.howToVerify);
    }
    if (lead.verdict !== undefined) {
      lines.push(`- **Self-check verdict**: ${lead.verdict.status.toUpperCase()} (${lead.verdict.method}) - ${lead.verdict.summary}`);
      lines.push(`  - Security Assessment: ${lead.verdict.securityAssessment} | Evidence: ${lead.verdict.evidenceStatus} | Scope: ${lead.verdict.scopeStatus}`);
      for (const c of lead.verdict.checks) {
        lines.push(`  - [${c.outcome}] ${c.kind}/${c.id}: ${c.detail}`);
      }
      if (lead.verdict.missing.length > 0) {
        lines.push(`- **Still needed**: ${lead.verdict.missing.join('; ')}`);
      }
    }
    if (lead.family === 'F1') {
      if (lead.credentialCheck !== undefined) {
        lines.push(`- **Credential Liveness Check**: [${lead.credentialCheck.status}] ${lead.credentialCheck.details} (checked at: ${new Date(lead.credentialCheck.checkedAt).toISOString()})`);
        lines.push(`  - Notice: This reports only what the provider accepted at the time of the check. It does not establish the credential's full permissions, exploitability, or authorization to use it.`);
      } else {
        lines.push(`- **Credential Liveness Check**: Not checked; no vendor API request was sent.`);
      }
    }
    if (lead.mediaObservation !== undefined) {
      const mo = lead.mediaObservation;
      lines.push('- Access not checked.');
      lines.push(`- **Media Resource Class**: \`${mo.resourceClass}\` (spec \`v${mo.mediaSpecVersion}\`) | **Observed via**: \`${mo.observedVia}\` (${mo.observationKind})`);
      if (mo.mimeType !== undefined) {
        lines.push(`- **Observed MIME**: \`${mo.mimeType}\`${mo.classificationConflict === true ? ' (CONFLICT with path suffix)' : ''}`);
      }
      if (mo.relationType !== undefined && mo.relatedSanitizedUrl !== undefined) {
        lines.push(`- **Sidecar Correlation**: \`${mo.relationType}\` (${mo.relationStrength ?? 'unknown'}) -> \`${mo.relatedSanitizedUrl}\``);
      }
      if (mo.sensitiveQueryKeyPresent || mo.signedUrlFamily !== 'none') {
        lines.push(`- **Token/Query Clues**: \`${mo.signedUrlFamily}\` (query values redacted; signature/authorization unverified)`);
      }
    }
    lines.push(`- **Observed Location**: \`${lead.evidence.location}\``);
    lines.push(`- **Evidence Preview**: \`${lead.evidence.preview}\``);
    if (typeof lead.evidence.context === 'string' && lead.evidence.context.length > 0) {
      lines.push(`- **Context**: ${lead.evidence.context}`);
    }
    if (lead.evidence.extractedNames !== undefined && lead.evidence.extractedNames.length > 0) {
      lines.push(`- **Extracted Names**: ${lead.evidence.extractedNames.join(', ')}`);
    }
    if (typeof lead.evidence.sanitizedExcerpt === 'string' && lead.evidence.sanitizedExcerpt.length > 0) {
      const fence = lead.evidence.sanitizedExcerpt.includes('````') ? '`````' : '````';
      lines.push(`- **Sanitized Excerpt**:${lead.evidence.excerptTruncated === true ? ' (truncated to safe limit)' : ''}`);
      lines.push(`${fence}text`);
      lines.push(lead.evidence.sanitizedExcerpt);
      lines.push(fence);
    }
    if (lead.tags !== undefined && lead.tags.length > 0) {
      lines.push(`- **Tags**: ${lead.tags.map(t => `\`${t}\``).join(' ')}`);
    }
    if (lead.chainIds !== undefined && lead.chainIds.length > 0) {
      lines.push(`- **Correlated Chains**: ${lead.chainIds.join(', ')}`);
    }
    if (lead.needs !== undefined && lead.needs.length > 0) {
      lines.push(`- **Needs** (to confirm impact): ${lead.needs.join('; ')}`);
    }
    if (lead.doesNotProve !== undefined && lead.doesNotProve.length > 0) {
      lines.push(`- **Does NOT prove**: ${lead.doesNotProve.join('; ')}`);
    }
    if (typeof lead.remediation === 'string' && lead.remediation.length > 0) {
      lines.push(`- **Remediation**: ${lead.remediation}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

/**
 * Exports leads to a sanitized JSON report.
 */
export function formatLeadsReportJson(leads: Lead[]): string {
  const sanitized = leads.map(sanitizeReportLead);
  return JSON.stringify(sanitized, null, 2);
}

/**
 * Canonical, privacy-minimized envelope for previewing or exporting one case.
 * Deliberately excludes session-linking IDs, source URLs/origins, timestamps,
 * and page excerpts. Keep additions allowlisted and safe by default.
 */
export interface SanitizedCaseEnvelope {
  schemaVersion: 1;
  case: {
    title: string;
    rule: string;
    family: string;
    potential: string;
    tier: string;
    confidence: number;
    scope: string;
    evidenceSource: string;
    componentAlias: string;
    expectedPolicy: string;
    policySource: 'active-scope-profile' | 'unconfigured-or-unspecified';
    control: string;
    duplicateRefs: string[];
    owner: string;
    retestResult: string;
    analystAssertion: 'analyst-asserted' | 'unconfirmed-hypothesis';
    observedFact: string;
    uncertainty: string[];
    nextObservations: string[];
    benignExplanations: string[];
  };
}

export function buildSanitizedCaseEnvelope(lead: Lead): SanitizedCaseEnvelope {
  const safe = sanitizeReportLead(lead);
  // A title or analyst note may repeat the very location omitted from a case.
  let hostname = '';
  try { hostname = new URL(lead.origin).hostname; } catch { /* no source host */ }
  const caseText = (value: string): string => {
    let text = value.replace(/(?:https?:)?\/\/[^\s"'<>()]+/gi, '[location]');
    // Strip ordinary e-mail addresses and host-like words even when they refer
    // to a different organization than the page's origin.
    text = text.replace(/[^\s<>"'()@,;]+@[^\s<>"'()@,;]+/gu, '[email]')
      .replace(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b(?::\d{1,5})?(?:\/[^\s<>"'()]*)?/gi, '[host]');
    if (hostname) {
      const escaped = hostname.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      text = text.replace(new RegExp(escaped, 'gi'), '[host]');
    }
    return text;
  };
  const componentAlias = `component-${sha256Hex(`${safe.origin}|${safe.family}`).slice(0, 8)}`;
  const policySource = safe.scopeStatus === 'in-scope' ? 'active-scope-profile' : 'unconfigured-or-unspecified';
  const analystAssertion =
    safe.verdict?.status === 'confirmed' || safe.triageState === 'triaged'
      ? 'analyst-asserted'
      : 'unconfirmed-hypothesis';
  const retestResult = safe.verdict
    ? `${safe.verdict.status} (${safe.verdict.method})`
    : 'not-retested';

  return {
    schemaVersion: 1,
    case: {
      title: caseText(safe.title),
      rule: safe.ruleId,
      family: safe.family,
      potential: safe.potential,
      tier: safe.tier,
      confidence: safe.confidence,
      scope: safe.scopeStatus,
      evidenceSource: safe.sourceSensor,
      componentAlias,
      expectedPolicy: caseText(safe.explain?.howToVerify ?? safe.remediation ?? 'Verify authorization policy and validate against intended exposure.'),
      policySource,
      control: caseText(safe.remediation ?? 'Verify authorization policy and validate against intended exposure.'),
      // Correlation identifiers link separate exports back to the same session.
      duplicateRefs: [],
      owner: 'unassigned',
      retestResult,
      analystAssertion,
      observedFact: caseText(safe.explain?.observed ?? safe.title),
      uncertainty: [safe.explain?.notVerified ?? 'Impact and exploitability are not verified.', ...safe.doesNotProve].map(caseText),
      nextObservations: safe.needs.map(caseText),
      benignExplanations: safe.explain === undefined ? [] : [caseText(safe.explain.likelyConfusions)],
    },
  };
}

export function formatSanitizedCaseJson(lead: Lead): string {
  return JSON.stringify(buildSanitizedCaseEnvelope(lead), null, 2);
}

export function formatSanitizedCaseMarkdown(lead: Lead): string {
  const { case: c } = buildSanitizedCaseEnvelope(lead);
  const bullets = (label: string, values: string[]) => [
    `- **${label}:**`,
    ...(values.length > 0 ? values.map(value => `  - ${value}`) : ['  - None recorded.']),
  ];
  return [
    `# ${c.title}`,
    '',
    `- **Rule / family:** ${c.rule} / ${c.family}`,
    `- **Component alias:** ${c.componentAlias}`,
    `- **Potential (hypothesis):** ${c.potential}`,
    `- **Evidence tier / source:** ${c.tier} / ${c.evidenceSource}`,
    `- **Confidence:** ${c.confidence}`,
    `- **Scope / policy source:** ${c.scope} (${c.policySource})`,
    `- **Expected policy:** ${c.expectedPolicy}`,
    `- **Control / remediation:** ${c.control}`,
    `- **Owner / retest / assertion:** ${c.owner} / ${c.retestResult} / ${c.analystAssertion}`,
    ...(c.duplicateRefs.length > 0 ? [`- **Correlated refs:** ${c.duplicateRefs.join(', ')}`] : []),
    '',
    `## Observed fact`, '', c.observedFact, '',
    ...bullets('Uncertainty', c.uncertainty), '',
    ...bullets('Next observations', c.nextObservations), '',
    ...bullets('Possible benign explanations', c.benignExplanations), '',
    '> Unconfirmed lead hypothesis; this export does not establish a verified vulnerability.',
  ].join('\n');
}

/**
 * Escapes spreadsheet formula injection triggers (`=`, `+`, `-`, `@`, tab, CR) inside CSV cells.
 */
export function escapeFormulaCell(value: string): string {
  const cleaned = String(value ?? '').replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  const guarded = /^(?:[\t\r\n]|\s*[=+\-@])/.test(cleaned) ? `'${cleaned}` : cleaned;
  return `"${guarded.replace(/"/g, '""')}"`;
}

/**
 * Exports sanitized case envelopes as spreadsheet-safe RFC 4180 CSV with formula injection protection.
 */
export function formatLeadsReportCsv(leads: Lead[]): string {
  const headers = [
    'Rule', 'Family', 'Title', 'Potential', 'Tier', 'Confidence',
    'Scope', 'ComponentAlias', 'Assertion', 'RetestResult', 'ObservedFact', 'BenignExplanations',
  ];
  const rows = leads.map((lead) => {
    const { case: c } = buildSanitizedCaseEnvelope(lead);
    return [
      c.rule,
      c.family,
      c.title,
      c.potential,
      c.tier,
      String(c.confidence),
      c.scope,
      c.componentAlias,
      c.analystAssertion,
      c.retestResult,
      c.observedFact,
      c.benignExplanations.join('; '),
    ].map(escapeFormulaCell).join(',');
  });
  return [headers.map(escapeFormulaCell).join(','), ...rows].join('\r\n');
}

/**
 * Exports leads to SARIF 2.1.0 format.
 *
 * SARIF severity note: Lead `potential` is an unconfirmed hypothesis, NOT a confirmed
 * vulnerability severity. SARIF `level` is always `"warning"` regardless of potential.
 * The `potential` value is preserved in `properties.potential` for tooling that wants it.
 */
export function formatLeadsReportSarif(leads: Lead[], coverage?: MediaCoverageSummary | null): string {
  const sanitized = leads.map(sanitizeReportLead);

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ACULYX Lead Engine',
            version: '2.0.0',
            informationUri: 'https://github.com/Gone27/Cookie-and-header-reader-extention',
            rules: Array.from(new Set(sanitized.map(l => l.ruleId))).map(ruleId => {
              const matching = sanitized.find(l => l.ruleId === ruleId);
              return {
                id: ruleId,
                shortDescription: {
                  text: matching !== undefined ? matching.title : ruleId,
                },
                properties: {
                  // potential is a hypothesis label, not a confirmed severity
                  potentialImpact: matching !== undefined ? matching.potential : 'unknown',
                },
              };
            }),
          },
        },
        ...(coverage?.enabled === true ? { properties: { mediaCoverage: mediaCoverageReport(coverage) } } : {}),
        results: sanitized.map(lead => ({
          ruleId: lead.ruleId,
          // INVARIANT: always "warning" — potential is unconfirmed hypothesis, not severity
          level: 'warning' as const,
          message: {
            text: `${lead.title}: ${lead.evidence.preview}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: lead.evidence.location,
                },
              },
            },
          ],
          properties: {
            // Preserve potential as informational, NOT as severity
            potential: lead.potential,
            tier: lead.tier,
            confidence: lead.confidence,
            scopeStatus: lead.scopeStatus,
            explain: lead.explain,
            needs: lead.needs ?? [],
            doesNotProve: lead.doesNotProve ?? [],
            corroborationStatus: 'unconfirmed',
            sanitizedCase: buildSanitizedCaseEnvelope(lead).case,
            ...(lead.subtype !== undefined ? { subtype: lead.subtype } : {}),
            ...(lead.resourceClass !== undefined ? { resourceClass: lead.resourceClass } : {}),
            ...(lead.mediaObservation !== undefined
              ? {
                  access: 'not checked',
                  mediaSpecVersion: lead.mediaObservation.mediaSpecVersion,
                  observedVia: lead.mediaObservation.observedVia,
                  observationKind: lead.mediaObservation.observationKind,
                  sanitizedUrl: lead.mediaObservation.sanitizedUrl,
                  classificationConflict: lead.mediaObservation.classificationConflict ?? false,
                  declaredReferenceObserved: lead.mediaObservation.declaredReferenceObserved ?? false,
                  resourceTimingEntryObserved: lead.mediaObservation.resourceTimingEntryObserved ?? false,
                  responseMetadataObserved: lead.mediaObservation.responseMetadataObserved ?? false,
                  matchedRules: lead.mediaObservation.matchedRules ?? [],
                  relationType: lead.mediaObservation.relationType,
                  relationStrength: lead.mediaObservation.relationStrength,
                }
              : {}),
            ...(lead.credentialCheck !== undefined ? { credentialCheck: lead.credentialCheck } : {}),
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
