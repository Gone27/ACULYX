import type { Lead } from '../types';
import {
  maskSecret,
  maskLocation,
  sanitizeEvidenceExcerpt,
  toExcerptEvidenceFields,
} from '../sieve/mask';

export interface FormInputDesc {
  name?: string | undefined;
  type?: string | undefined;
  value?: string | undefined;
}

export interface FormDesc {
  action?: string | undefined;
  method?: string | undefined;
  inputs?: FormInputDesc[] | undefined;
}

export interface AuthDetectionContext {
  url: string;
  forms?: FormDesc[];
  storageKeys?: string[];
}

const CSRF_INPUT_NAMES = /^(csrf|_csrf|csrf_token|xsrf|xsrf_token|authenticity_token|__requestverificationtoken|token|nonce|csrfmiddlewaretoken)$/i;

const PRIVILEGED_INPUT_NAMES = /^(role|isadmin|is_admin|admin|privilege|permissions|access_level|group)$/i;

function nextLeadId(prefix: string): string {
  const uid = typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID().replace(/-/g, '').slice(0, 12)
    : Math.random().toString(36).slice(2, 14);
  return `LD-${prefix}-${uid}`;
}

export function detectAuthLeads(
  context: AuthDetectionContext,
  scopeStatus: Lead['scopeStatus'] = 'unknown'
): Lead[] {
  const leads: Lead[] = [];
  const { url, forms = [], storageKeys = [] } = context;

  const origin = (() => {
    try {
      return new URL(url).origin;
    } catch {
      return 'https://unknown';
    }
  })();

  // 1. AUTH-001: OAuth Parameters Analysis
  try {
    const parsedUrl = new URL(url);
    const params = parsedUrl.searchParams;

    const responseType = params.get('response_type');
    const redirectUri = params.get('redirect_uri');
    const hasState = params.has('state');
    const hasCodeChallenge = params.has('code_challenge');

    const isOauthEndpoint =
      responseType !== null ||
      parsedUrl.pathname.includes('/oauth') ||
      parsedUrl.pathname.includes('/authorize') ||
      redirectUri !== null;

    if (isOauthEndpoint) {
      const oauthParamKeys = Array.from(params.keys()).join(', ');
      const safeOauthSummary = `OAuth URL: ${maskLocation(url)}${oauthParamKeys.length > 0 ? `\nQuery parameters: ${oauthParamKeys}` : ''}`;
      if (responseType === 'token') {
        leads.push({
          id: nextLeadId('AUTH-IMPLICIT'),
          ruleId: 'AUTH-001',
          family: 'F4',
          tier: 'observed',
          potential: 'high',
          confidence: 0.95,
          title: 'OAuth Implicit Flow (response_type=token) Detected',
          needs: ['verify if token is returned in URL fragment and susceptible to token leakage'],
          doesNotProve: ['token interception'],
          evidence: {
            preview: maskSecret(`response_type=token redirect_uri=${redirectUri !== null && redirectUri.length > 0 ? redirectUri : 'none'}`),
            location: maskLocation(url),
            context: 'OAuth authorization request with implicit token grant',
            ...toExcerptEvidenceFields(sanitizeEvidenceExcerpt(safeOauthSummary)),
          },
          tags: ['oauth', 'oauth-flow', 'implicit-grant'],
          scopeStatus,
          timestamp: Date.now(),
          origin,
          url,
          sourceSensor: 'S1',
          remediation: 'Migrate to OAuth 2.1 authorization code flow with PKCE.',
        });
      }

      const hasRt = responseType !== null && responseType.length > 0;
      const hasRu = redirectUri !== null && redirectUri.length > 0;
      if (!hasState && (hasRt || hasRu)) {
        leads.push({
          id: nextLeadId('AUTH-NOSTATE'),
          ruleId: 'AUTH-001',
          family: 'F4',
          tier: 'strong',
          potential: 'medium',
          confidence: 0.85,
          title: 'OAuth Authorization Request Missing State Parameter',
          needs: ['test CSRF on OAuth callback endpoint'],
          doesNotProve: ['account takeover via OAuth CSRF'],
          evidence: {
            preview: maskSecret(url),
            location: maskLocation(url),
            context: 'OAuth authorization request without state parameter',
            ...toExcerptEvidenceFields(sanitizeEvidenceExcerpt(safeOauthSummary)),
          },
          tags: ['oauth', 'oauth-flow', 'missing-state'],
          scopeStatus,
          timestamp: Date.now(),
          origin,
          url,
          sourceSensor: 'S1',
        });
      }

      if (responseType === 'code' && !hasCodeChallenge) {
        leads.push({
          id: nextLeadId('AUTH-NOPKCE'),
          ruleId: 'AUTH-001',
          family: 'F4',
          tier: 'weak',
          potential: 'low',
          confidence: 0.7,
          title: 'OAuth Authorization Flow Missing PKCE code_challenge',
          needs: ['verify if client is a public client (SPA/mobile) requiring PKCE'],
          doesNotProve: ['auth code interception'],
          evidence: {
            preview: maskSecret(url),
            location: maskLocation(url),
            context: 'OAuth authorization code flow without PKCE code_challenge parameter',
            ...toExcerptEvidenceFields(sanitizeEvidenceExcerpt(safeOauthSummary)),
          },
          tags: ['oauth', 'missing-pkce'],
          scopeStatus,
          timestamp: Date.now(),
          origin,
          url,
          sourceSensor: 'S1',
        });
      }
    }
  } catch {
    // Ignore URL parse error
  }

  // 2. AUTH-002: State-Changing Forms without Anti-CSRF Token
  for (const form of forms) {
    const rawMethod = form.method;
    const method = (typeof rawMethod === 'string' && rawMethod.length > 0 ? rawMethod : 'GET').toUpperCase();
    if (method === 'POST') {
      const inputs = form.inputs !== undefined ? form.inputs : [];
      const hasCsrf = inputs.some(i => typeof i.name === 'string' && i.name.length > 0 && CSRF_INPUT_NAMES.test(i.name.trim()));

      if (!hasCsrf) {
        const actionStr = typeof form.action === 'string' && form.action.length > 0 ? form.action : 'self';
        const targetStr = typeof form.action === 'string' && form.action.length > 0 ? form.action : url;
        leads.push({
          id: nextLeadId('AUTH-CSRF'),
          ruleId: 'AUTH-002',
          family: 'F4',
          tier: 'weak',
          potential: 'low',
          confidence: 0.6,
          title: 'POST Form Markup Lacks Visible Anti-CSRF Hidden Input (Heuristic)',
          needs: [
            'verify Set-Cookie SameSite attributes on session cookies',
            'verify server-side Origin/Referer validation or custom-header token enforcement',
          ],
          doesNotProve: [
            'exploitable CSRF vulnerability — static DOM markup inspection cannot observe SameSite cookies, Fetch/XHR custom headers, or server-side checks',
          ],
          evidence: {
            preview: maskSecret(`form action=${actionStr} method=POST inputs=${inputs.length}`),
            location: maskLocation(url),
            context: `POST form target: ${targetStr}`,
            extractedNames: inputs.map(i => i.name).filter((n): n is string => typeof n === 'string' && n.length > 0),
            ...toExcerptEvidenceFields(
              sanitizeEvidenceExcerpt(
                `<form method="POST" action="${maskLocation(actionStr)}">\nInputs: ${inputs
                  .map((i) => `${typeof i.name === 'string' && i.name.length > 0 ? i.name : '(unnamed)'}:${typeof i.type === 'string' && i.type.length > 0 ? i.type : 'text'}`)
                  .join(', ') || '(none)'}`,
              ),
            ),
          },
          tags: ['csrf', 'missing-csrf', 'state-changing-form'],
          scopeStatus,
          timestamp: Date.now(),
          origin,
          url,
          sourceSensor: 'S3',
          remediation: 'Confirm whether state-changing requests are protected by anti-CSRF tokens, SameSite=Lax/Strict cookies, or custom request-header verification.',
        });
      }
    }

    // 3. AUTH-003: Insecure Form Inputs / Password over HTTP / Hidden Privilege fields
    const inputs = form.inputs !== undefined ? form.inputs : [];
    const isFormActionHttp = typeof form.action === 'string' && form.action.startsWith('http://');
    const isPageHttp = url.startsWith('http://');
    const isFormCleartext = isFormActionHttp || isPageHttp;

    for (const input of inputs) {
      const inputType = typeof input.type === 'string' ? input.type.toLowerCase() : undefined;
      if (inputType === 'password' && isFormCleartext) {
        leads.push({
          id: nextLeadId('AUTH-CLEARTEXT'),
          ruleId: 'AUTH-003',
          family: 'F4',
          tier: 'observed',
          potential: 'high',
          confidence: 1.0,
          title: isFormActionHttp
            ? 'Password Form Submits to Insecure Cleartext HTTP Action'
            : 'Password Input Submitted Over Unencrypted HTTP',
          needs: ['verify form action protocol and network transport'],
          doesNotProve: ['network eavesdropping active'],
          evidence: {
            preview: maskSecret(typeof input.name === 'string' && input.name.length > 0 ? input.name : 'password'),
            location: maskLocation(url),
            context: isFormActionHttp ? `Form action target: ${form.action}` : 'Page loaded over cleartext HTTP',
            ...toExcerptEvidenceFields(
              sanitizeEvidenceExcerpt(
                `Form method: ${method}\nAction: ${typeof form.action === 'string' && form.action.length > 0 ? maskLocation(form.action) : maskLocation(url)}\nPassword field name: ${typeof input.name === 'string' && input.name.length > 0 ? input.name : 'password'}`,
              ),
            ),
          },
          tags: ['cleartext-credentials', 'http-insecure'],
          scopeStatus,
          timestamp: Date.now(),
          origin,
          url: maskLocation(url),
          sourceSensor: 'S3',
        });
      }

      if (typeof input.name === 'string' && input.name.length > 0 && PRIVILEGED_INPUT_NAMES.test(input.name.trim())) {
        leads.push({
          id: nextLeadId('AUTH-ROLEFIELD'),
          ruleId: 'AUTH-003',
          family: 'F4',
          tier: 'weak',
          potential: 'medium',
          confidence: 0.65,
          title: `Privileged Input Field in Form: ${input.name}`,
          needs: ['test client-side privilege tampering on form submission'],
          doesNotProve: ['mass-assignment or privilege escalation vulnerability'],
          evidence: {
            preview: maskSecret(input.name),
            location: maskLocation(url),
            extractedNames: [input.name],
            context: `Privileged form field '${input.name}' (${inputType ?? 'unknown'}) in form targeting ${typeof form.action === 'string' && form.action.length > 0 ? maskLocation(form.action) : maskLocation(url)}`,
            ...toExcerptEvidenceFields(
              sanitizeEvidenceExcerpt(
                `<input name="${input.name}" type="${inputType ?? 'unknown'}"> in <form method="${method}" action="${typeof form.action === 'string' && form.action.length > 0 ? maskLocation(form.action) : maskLocation(url)}">`,
              ),
            ),
          },
          tags: ['privilege-field', 'mass-assignment'],
          scopeStatus,
          timestamp: Date.now(),
          origin,
          url,
          sourceSensor: 'S3',
        });
      }
    }
  }

  // 4. AUTH-004: Token / Auth Keys in Web Storage (Store Key Name Only!)
  for (const key of storageKeys) {
    if (
      /^(jwt|token|access_token|auth_token|id_token|session_token|bearer)$/i.test(key) ||
      key.toLowerCase().includes('token') ||
      key.toLowerCase().includes('auth')
    ) {
      leads.push({
        id: nextLeadId('AUTH-STORAGE'),
        ruleId: 'AUTH-004',
        family: 'F4',
        tier: 'observed',
        potential: 'low',
        confidence: 0.9,
        title: `Authentication Token Found in Web Storage: ${key}`,
        needs: ['verify XSS blast radius for stored token'],
        doesNotProve: ['token leakage or XSS presence'],
        evidence: {
          preview: maskSecret(key),
          location: maskLocation(url),
          extractedNames: [key],
          context: `Storage key: ${key} (INVARIANT: value never accessed or stored)`,
        },
        tags: ['web-storage', 'token-storage'],
        scopeStatus,
        timestamp: Date.now(),
        origin,
        url,
        sourceSensor: 'S3',
      });
    }
  }

  return leads;
}
