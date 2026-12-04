import type { Lead } from '../types';
import type { ScopeProfile, ScopeRule } from '../../shared/scope/contracts';
import {
  maskSecret,
  maskLocation,
  sanitizeEvidenceExcerpt,
  isExcerptDisallowedLead,
  MAX_EVIDENCE_EXCERPT_CHARS,
} from '../sieve/mask';
import { redactAllSecrets } from '../../shared/reporting/report-builder';
import { sanitizeFacts, sanitizeVerdict } from '../verify/sanitize';
import { sanitizeCredentialCheck } from '../store/lead-store';
import { sanitizeMediaObservation } from '../store/media-store';

const VALID_FAMILIES = new Set<string>(['F1', 'F2', 'F3', 'F4', 'F5', 'F6', 'F7', 'F8']);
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

  for (const p of params) {
    if (p.trim().length > 0) {
      uniqueNames.add(p.trim());
    }
  }

  for (const ep of endpoints) {
    const segments = ep.split(/[/\\?&#=._-]+/).filter(s => s.trim().length > 0);
    for (const seg of segments) {
      if (!/^[0-9]+$/.test(seg) && seg.length > 1) {
        uniqueNames.add(seg.trim());
      }
    }
    if (ep.trim().length > 0) {
      uniqueNames.add(ep.trim());
    }
  }

  return Array.from(uniqueNames).join('\n');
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

  const family = VALID_FAMILIES.has(lead.family) ? lead.family : 'F8';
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

/**
 * Exports leads to a Markdown report without leaking secrets or canaries.
 */
export function formatLeadsReportMarkdown(leads: Lead[]): string {
  const sanitized = leads.map(sanitizeReportLead);

  const lines: string[] = [
    '# ACULYX Security Leads Assessment Report',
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
 * Exports leads to SARIF 2.1.0 format.
 *
 * SARIF severity note: Lead `potential` is an unconfirmed hypothesis, NOT a confirmed
 * vulnerability severity. SARIF `level` is always `"warning"` regardless of potential.
 * The `potential` value is preserved in `properties.potential` for tooling that wants it.
 */
export function formatLeadsReportSarif(leads: Lead[]): string {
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
            needs: lead.needs ?? [],
            doesNotProve: lead.doesNotProve ?? [],
            corroborationStatus: 'unconfirmed',
            ...(lead.subtype !== undefined ? { subtype: lead.subtype } : {}),
            ...(lead.resourceClass !== undefined ? { resourceClass: lead.resourceClass } : {}),
            ...(lead.mediaObservation !== undefined
              ? {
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
