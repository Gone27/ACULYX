export const endpointCallExplanation = {
  version: 1,
  kind: 'script-request-call',
  observed: 'A script contains a request call with a route argument.',
  inferred: 'The application may use this route when that code runs.',
  notVerified: 'Runtime reachability, required permissions and access policy.',
  likelyConfusions: 'Unused code, development routes and public APIs.',
  howToVerify: 'Compare the call site with a request already observed during normal use.',
} as const;

export const assignmentExplanation = {
  version: 1,
  kind: 'possible-secret-assignment',
  observed: 'A credential-like key has a value with high character diversity.',
  inferred: 'The value may be a credential or another application identifier.',
  notVerified: 'Whether the value grants access, is current, or belongs to production.',
  likelyConfusions: 'UUIDs, example values, public client identifiers and test configuration.',
  howToVerify: 'Review the key purpose and deployment configuration with the application owner.',
} as const;

export const debugExplanation = {
  version: 1,
  kind: 'debug-signature',
  observed: 'Response text matched a debug message or stack trace pattern.',
  inferred: 'The page may expose implementation details.',
  notVerified: 'Whether the error is live, who can see it and whether it contains sensitive information.',
  likelyConfusions: 'Documentation, example traces and error-monitoring dashboards.',
  howToVerify: 'Review the masked excerpt alongside the intended audience and production error settings.',
} as const;

export const mediaExplanation = {
  version: 1,
  kind: 'media-reference',
  observed: 'A resource reference appeared in page or browser metadata.',
  inferred: 'Its name, type or context may indicate a media asset or document.',
  notVerified: 'File contents, intended audience and access permissions. Access was not checked.',
  likelyConfusions: 'Public assets, placeholders, previews and expired links.',
  howToVerify: 'Compare the recorded source and classification with the intended visibility policy.',
} as const;

export const authFlowExplanation = {
  version: 1,
  kind: 'auth-boundary-clue',
  observed: 'An authentication, session, or token-handling pattern was detected in page or header state.',
  inferred: 'Session scope, cookie flags, or authorization checks may warrant manual inspection.',
  notVerified: 'Server enforcement, account privileges, or cross-tenant exploitability.',
  likelyConfusions: 'Intentional SSO login redirects, public OAuth client configs, or non-sensitive cookies.',
  howToVerify: 'Inspect server authorization behavior using controlled, authorized test accounts.',
} as const;

export const domSinkExplanation = {
  version: 1,
  kind: 'dom-sink-flow',
  observed: 'Client-side script execution touched a sink or unsafe message listener API.',
  inferred: 'Untrusted input reaching this sink could execute scripts or leak data if unsanitized.',
  notVerified: 'Whether caller input is attacker-controlled or sanitized upstream before reaching the sink.',
  likelyConfusions: 'Framework internals, trusted templating, or static constant assignments.',
  howToVerify: 'Trace data flow from source to sink with benign markers in authorized DevTools testing.',
} as const;

export const misconfigExplanation = {
  version: 1,
  kind: 'policy-misconfiguration',
  observed: 'A security policy header (CORS, CSP, or subdomain/host target) matched a permissive pattern.',
  inferred: 'Origin trust boundaries or framing/script restrictions may be looser than intended.',
  notVerified: 'Whether sensitive data is returned on that endpoint or if compensating controls apply.',
  likelyConfusions: 'Public CDN assets intentionally serving wildcard CORS or report-only directives.',
  howToVerify: 'Check whether authenticated responses share sensitive data under the permissive policy.',
} as const;

export const genericHypothesisExplanation = {
  version: 1,
  kind: 'generic-hypothesis',
  observed: 'Passive inspection matched a heuristic indicator on this origin.',
  inferred: 'This observation may indicate a configuration or code pattern to review.',
  notVerified: 'Exploitability, server-side authorization enforcement, and business sensitivity.',
  likelyConfusions: 'Intentional public features, framework defaults, fixtures, or documentation examples.',
  howToVerify: 'Rule out benign explanations first, then validate against intended security requirements.',
} as const;

export const csvExportExplanation = {
  version: 1,
  kind: 'data-export-reference',
  observed: 'A CSV tabular data export reference appeared in page or response metadata.',
  inferred: 'It may represent a downloadable data export rather than an Office document.',
  notVerified: 'Row contents, sensitivity, intended audience, and access permissions. Access was not checked.',
  likelyConfusions: 'Public sample spreadsheets, templates, static charts, or open datasets.',
  howToVerify: 'Confirm whether the CSV export is intentionally public or requires authorization.',
} as const;

export type RuleExplanation =
  | typeof endpointCallExplanation
  | typeof assignmentExplanation
  | typeof debugExplanation
  | typeof mediaExplanation
  | typeof csvExportExplanation
  | typeof authFlowExplanation
  | typeof domSinkExplanation
  | typeof misconfigExplanation
  | typeof genericHypothesisExplanation;

const byRule = new Map<string, RuleExplanation>([
  ['SEC-001', assignmentExplanation],
  ['SEC-002', assignmentExplanation],
  ['SEC-003', assignmentExplanation],
  ['SEC-004', assignmentExplanation],
  ['END-001', endpointCallExplanation],
  ['END-002', endpointCallExplanation],
  ['END-003', endpointCallExplanation],
  ['END-004', endpointCallExplanation],
  ['MAP-001', endpointCallExplanation],
  ['ERR-001', debugExplanation],
  ['ERR-002', debugExplanation],
  ['AUTH-001', authFlowExplanation],
  ['AUTH-002', authFlowExplanation],
  ['AUTH-003', authFlowExplanation],
  ['AUTH-004', authFlowExplanation],
  ['PRM-001', endpointCallExplanation],
  ['SINK-001', domSinkExplanation],
  ['SINK-002', domSinkExplanation],
  ['SINK-003', domSinkExplanation],
  ['SINK-004', domSinkExplanation],
  ['CORS-001', misconfigExplanation],
  ['CSP-101', misconfigExplanation],
  ['TAKEOVER-001', misconfigExplanation],
  ['HYD-001', endpointCallExplanation],
  ['PRV-001', authFlowExplanation],
  ['MEDIA-OBS-001', mediaExplanation],
  ['MEDIA-DATA-001', csvExportExplanation],
  ['MEDIA-CLASS-001', mediaExplanation],
  ['MEDIA-CLASS-002', mediaExplanation],
  ['MEDIA-CONTEXT-001', mediaExplanation],
  ['MEDIA-QRY-004', mediaExplanation],
  ['MEDIA-TOKEN-001', mediaExplanation],
]);

/** Returns the curated explanation for a rule or the safe generic fallback. */
export function getExplanationForRule(rule: string): RuleExplanation {
  return byRule.get(rule) ?? genericHypothesisExplanation;
}

/** Storage and IPC can select a known explanation, never supply the displayed text. */
export function readExplanation(raw: unknown, rule: string): RuleExplanation | undefined {
  const reviewed = byRule.get(rule);
  if (!reviewed || raw === null || typeof raw !== 'object' ||
      !('version' in raw) || raw.version !== reviewed.version || !('kind' in raw) || raw.kind !== reviewed.kind) {
    return undefined;
  }
  return reviewed;
}
