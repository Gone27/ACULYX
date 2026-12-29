import type { TabState, Finding, CoverageInfo, ApiEndpointState } from './types';
import { sanitizeUrlForStorage, sanitizeCspPolicyForStorage } from '../rules/utils';
import { redactAllSecrets } from './reporting/report-builder';

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          helpUri?: string;
          properties?: Record<string, unknown>;
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      ruleIndex?: number;
      level: 'error' | 'warning' | 'note';
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
        };
      }>;
      properties?: Record<string, unknown>;
    }>;
    properties: Record<string, unknown>;
  }>;
}

// Keep only named scalar fields. Never spread stored objects into a report.
// A nested object in a primitive slot may contain arbitrary extra data.
function fields<T extends object, K extends keyof T>(value: T, ...keys: K[]): Pick<T, K> {
  const result = {} as Pick<T, K>;
  for (const key of keys) {
    const item = value?.[key];
    if (item === null || typeof item === 'boolean' || typeof item === 'number' || typeof item === 'string') {
      result[key] = item;
    }
  }
  return result;
}

function reportOrigin(value: string): string {
  try {
    const parsed = new URL(value);
    return /^https?:$/.test(parsed.protocol) ? parsed.origin : '';
  } catch {
    return '';
  }
}

export function sanitizeFindingForExport(finding: Finding): Finding {
  const sanitized: Finding = {
    ...fields(finding, 'ruleId', 'category', 'severity', 'confidence', 'provenance', 'outcome', 'scoreEligible', 'scopeStatus'),
    title: redactAllSecrets(finding.title ?? ''),
    evidence: redactAllSecrets(finding.evidence ?? ''),
    recommendation: redactAllSecrets(finding.recommendation ?? ''),
    reference:
      typeof finding.reference === 'string'
        ? sanitizeUrlForStorage(redactAllSecrets(finding.reference))
        : '',
  };

  if (typeof finding.impact === 'string' && finding.impact.length > 0) {
    sanitized.impact = redactAllSecrets(finding.impact);
  }
  if (typeof finding.sourceUrl === 'string' && finding.sourceUrl.length > 0) {
    sanitized.sourceUrl = sanitizeUrlForStorage(finding.sourceUrl);
  }
  if (Array.isArray(finding.limitations)) {
    sanitized.limitations = finding.limitations.map((lim) => redactAllSecrets(lim));
  }

  return sanitized;
}

export function sanitizeTrustForExport(source: TabState['subdomainTrust']): TabState['subdomainTrust'] {
  return {
    hasEscalationPath: source?.hasEscalationPath === true,
    vectors: Array.isArray(source?.vectors)
      ? source.vectors.map(v => ({
          ...fields(v, 'risk', 'present'),
          id: redactAllSecrets(v.id ?? ''),
          label: redactAllSecrets(v.label ?? ''),
          detail: redactAllSecrets(v.detail ?? ''),
        }))
      : [],
  };
}

/** Export selected metadata only. Omit header contents and arbitrary extension fields. */
export function sanitizeStateForExport(state: TabState): TabState {
  const cloned: TabState = {
    coverage: reportCoverage(state.coverage),
    ...fields(state, 'tabId', 'grade', 'score', 'qualityScore', 'qualityGrade', 'scoreVersion',
      'monitoredByUser', 'updatedAt', 'navigationGeneration', 'isIncognito', 'scopeStatus'),
    origin: reportOrigin(state.origin),
    url: sanitizeUrlForStorage(state.url),
    cookies: Array.isArray(state.cookies)
      ? state.cookies.map(c => ({
          ...fields(c, 'domainAttributePresent', 'pathAttributePresent', 'secure', 'httpOnly', 'sameSite',
            'session', 'expiresAt', 'partitioned', 'setByJs', 'isThirdParty', 'evidenceSource'),
          name: redactAllSecrets(c.name ?? ''),
          domain: redactAllSecrets(c.domain ?? ''),
          path: sanitizeUrlForStorage(c.path),
          ...(typeof c.setterUrl === 'string' ? { setterUrl: sanitizeUrlForStorage(c.setterUrl) } : {}),
        }))
      : [],
    findings: Array.isArray(state.findings) ? state.findings.map(sanitizeFindingForExport) : [],
    hops: Array.isArray(state.hops)
      ? state.hops.map(h => ({
          ...fields(h, 'requestMethod', 'requestId', 'status', 'fromCache', 'isHstsUpgrade', 'capturedAt',
            'headersDiffer', 'timestamp', 'redirectCount', 'generation', 'isSubFrame'),
          url: sanitizeUrlForStorage(h.url),
          headers: {},
          rawHeaders: [],
        }))
      : [],
    scoreBreakdown: Array.isArray(state.scoreBreakdown)
      ? state.scoreBreakdown.map(sb => ({
          ...fields(sb, 'ruleId', 'severity', 'weight', 'penalty', 'rawWeight', 'appliedPenalty', 'cacheDiscount', 'fromCache'),
          title: redactAllSecrets(sb.title ?? ''),
        }))
      : [],
    subdomainTrust: sanitizeTrustForExport(state.subdomainTrust),
  };

  if (typeof state.scopeReason === 'string') {
    cloned.scopeReason = redactAllSecrets(state.scopeReason);
  }
  if (Array.isArray(state.captureFindings)) {
    cloned.captureFindings = state.captureFindings.map(sanitizeFindingForExport);
  }

  if (state.apiEndpoints instanceof Map) {
    const sanitizedApi = new Map<string, ApiEndpointState>();
    for (const [key, val] of state.apiEndpoints.entries()) {
      sanitizedApi.set(sanitizeUrlForStorage(key), {
        isFirstParty: val.isFirstParty === true,
        normalizedPath: sanitizeUrlForStorage(val.normalizedPath),
        lastHop: {
          ...fields(val.lastHop, 'requestId', 'tabId', 'method', 'status', 'isThirdParty', 'timestamp', 'fromCache', 'generation'),
          headers: {},
          rawHeaders: [],
          url: sanitizeUrlForStorage(val.lastHop.url),
          normalizedPath: sanitizeUrlForStorage(val.lastHop.normalizedPath),
        },
        findings: Array.isArray(val.findings) ? val.findings.map(sanitizeFindingForExport) : [],
      });
    }
    cloned.apiEndpoints = sanitizedApi;
  }

  return cloned;
}

function reportCoverage(coverage: CoverageInfo): CoverageInfo {
  const cov: CoverageInfo = {
    ...fields(coverage, 'hopsExpected', 'hopsCaptured', 'hasCache', 'hasServiceWorker',
      'serviceWorkerStatus', 'isRestricted', 'metaCspFound'),
    serviceWorkerUrl:
      typeof coverage?.serviceWorkerUrl === 'string' && coverage.serviceWorkerUrl.length > 0
        ? sanitizeUrlForStorage(coverage.serviceWorkerUrl)
        : null,
    metaCspPolicies: Array.isArray(coverage?.metaCspPolicies)
      ? coverage.metaCspPolicies.map((p) => sanitizeCspPolicyForStorage(p))
      : [],
    blindSpots: Array.isArray(coverage?.blindSpots)
      ? coverage.blindSpots.map((spot) => redactAllSecrets(spot))
      : [],
  };
  if (Array.isArray(coverage?.ledger)) {
    cov.ledger = coverage.ledger.map(entry => ({
      ...fields(entry, 'type', 'source', 'status', 'timestamp'),
      url: sanitizeUrlForStorage(entry.url),
      ...(typeof entry.notes === 'string' ? { notes: redactAllSecrets(entry.notes) } : {}),
    }));
  }
  return cov;
}

/**
 * Generates a SARIF 2.1.0 document from TabState using the shared report projection.
 */
export function generateSarif(state: TabState): SarifLog {
  const sanitized = sanitizeStateForExport(state);
  const rules = new Map<string, Finding>();
  for (const finding of sanitized.findings) {
    if (!rules.has(finding.ruleId)) rules.set(finding.ruleId, finding);
  }
  const ruleList = [...rules.entries()];
  const ruleIndexes = new Map(ruleList.map(([ruleId], index) => [ruleId, index]));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ACULYX',
            version: '2.0.0',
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
        results: sanitized.findings.map((finding) => {
          const ruleIndex = ruleIndexes.get(finding.ruleId);
          const artifactUri =
            typeof finding.sourceUrl === 'string' && finding.sourceUrl.length > 0
              ? sanitizeUrlForStorage(finding.sourceUrl)
              : sanitized.url;
          return {
            ruleId: finding.ruleId,
            ...(ruleIndex !== undefined ? { ruleIndex } : {}),
            level:
              finding.severity === 'critical' || finding.severity === 'high'
                ? ('error' as const)
                : finding.severity === 'medium'
                  ? ('warning' as const)
                  : ('note' as const),
            message: { text: `${finding.title}\n${finding.recommendation}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: artifactUri },
                },
              },
            ],
            properties: {
              evidence: finding.evidence,
              impact: finding.impact,
              category: finding.category,
              confidence: finding.confidence ?? 'deterministic',
            },
          };
        }),
        properties: {
          target: sanitized.url,
          score: sanitized.score,
          grade: sanitized.grade,
          qualityScore: sanitized.qualityScore,
          qualityGrade: sanitized.qualityGrade,
          serviceWorkerUrl: sanitized.coverage.serviceWorkerUrl,
          metaCspPolicies: sanitized.coverage.metaCspPolicies ?? [],
        },
      },
    ],
  };
}

export const generateSarifReport = generateSarif;

/**
 * Exports SARIF 2.1.0 report as a formatted JSON string.
 */
export function exportSarifReport(state: TabState): string {
  return JSON.stringify(generateSarif(state), null, 2);
}

/**
 * Exports sanitized TabState as JSON string.
 */
export function exportJsonReport(state: TabState): string {
  const sanitized = sanitizeStateForExport(state);
  return JSON.stringify(
    sanitized,
    (_key, val: unknown) => {
      if (val instanceof Map) {
        return Array.from(val.entries());
      }
      return val;
    },
    2
  );
}

export const generateJsonReport = exportJsonReport;

/**
 * Exports sanitized TabState as Markdown report.
 */
export function exportMarkdownReport(state: TabState): string {
  const sanitized = sanitizeStateForExport(state);
  const date = new Date(sanitized.updatedAt || Date.now()).toISOString();
  let md = `# Security Audit Report — ${sanitized.origin}\n\n`;
  md += `**Date:** ${date}  \n`;
  md += `**Target URL:** ${sanitized.url}  \n`;
  md += `**Overall Security Grade:** **${sanitized.grade}** (${sanitized.score} / 100)  \n\n`;
  md += `**Configuration Quality:** ${sanitized.qualityGrade ?? 'A'} (${sanitized.qualityScore ?? 100} / 100)  \n\n`;

  md += `## Executive Summary\n`;
  md += `ACULYX conducted an automated, passive inspection of HTTP response headers and cookies for \`${sanitized.origin}\`.\n\n`;

  if (sanitized.subdomainTrust.hasEscalationPath) {
    md += `> ⚠️ **Subdomain Escalation Path Detected:** Trust bridges exist between this site and its subdomains that could allow a compromised subdomain to compromise main-domain sessions or data.\n\n`;
  }

  md += `## Key Findings (${sanitized.findings.length} total)\n\n`;
  if (sanitized.findings.length === 0) {
    md += `No security weaknesses detected. All standard headers and cookie protections are configured properly.\n\n`;
  } else {
    for (const f of sanitized.findings) {
      md += `### [${f.severity.toUpperCase()}] ${f.title}\n`;
      md += `- **Rule ID:** \`${f.ruleId}\`\n`;
      if (f.impact != null && f.impact.length > 0) md += `- **Real-World Impact:** ${f.impact}\n`;
      if (f.evidence.length > 0) md += `- **Evidence:** \`${f.evidence}\`\n`;
      md += `- **Recommendation:** ${f.recommendation}\n`;
      if (f.reference) md += `- **Reference:** ${f.reference}\n`;
      md += `\n`;
    }
  }

  if (Array.isArray(sanitized.subdomainTrust.vectors) && sanitized.subdomainTrust.vectors.length > 0) {
    md += `## Subdomain Trust Analysis\n\n`;
    md += `| Vector ID | Assessment | Detail |\n`;
    md += `|---|---|---|\n`;
    for (const v of sanitized.subdomainTrust.vectors) {
      const status = v.present === true ? '⚠️ Risk confirmed' : v.present === false ? '✅ Protected' : 'ℹ️ N/A';
      md += `| \`${v.id}\` | ${status} | ${v.detail} |\n`;
    }
    md += `\n`;
  }

  const hasSw = typeof sanitized.coverage.serviceWorkerUrl === 'string' && sanitized.coverage.serviceWorkerUrl.length > 0;
  const hasMetaCsp = Array.isArray(sanitized.coverage.metaCspPolicies) && sanitized.coverage.metaCspPolicies.length > 0;

  if (hasSw || hasMetaCsp) {
    md += `## Coverage\n\n`;
    if (hasSw && sanitized.coverage.serviceWorkerUrl !== null) {
      md += `- **Service Worker:** \`${sanitized.coverage.serviceWorkerUrl}\`\n`;
    }
    if (hasMetaCsp && Array.isArray(sanitized.coverage.metaCspPolicies)) {
      md += `- **Meta CSP Policies:**\n`;
      for (const p of sanitized.coverage.metaCspPolicies) {
        md += `  - \`${p}\`\n`;
      }
    }
    md += `\n`;
  }

  md += `---\n*Generated locally by ACULYX - Header & Cookie Security Checker*\n`;
  return md;
}

export const generateMarkdownReport = exportMarkdownReport;
