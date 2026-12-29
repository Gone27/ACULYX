import { describe, it, expect, beforeEach } from 'vitest';
import {
  sanitizeEvidenceExcerpt,
  extractSanitizedExcerptWindow,
  MAX_EVIDENCE_EXCERPT_CHARS,
} from '../../src/leads/sieve/mask';
import {
  buildEvidenceDetailsViewModel,
  buildEvidenceDetailsContainerId,
  SECRET_NOT_RETAINED_NOTICE,
  NO_EXCERPT_RETAINED_NOTICE,
} from '../../src/leads/sieve/evidence-details';
import { readExplanation } from '../../src/leads/explanation';
import { detectEndpoints } from '../../src/leads/detectors/f2-endpoints';
import { detectSourceMaps } from '../../src/leads/detectors/f3-sourcemaps';
import { detectAuthLeads } from '../../src/leads/detectors/f4-auth';
import { detectParamLeads, detectReflectedInput } from '../../src/leads/detectors/f5-params';
import { detectHeaderLeads } from '../../src/leads/detectors/f6-headers';
import { detectBodyLeads } from '../../src/leads/detectors/f7-body';
import { detectReconLeads } from '../../src/leads/detectors/f8-recon';
import { detectSecrets } from '../../src/leads/detectors/f1-secrets';
import { LeadStore } from '../../src/leads/store/lead-store';
import { MediaInventoryStore } from '../../src/leads/store/media-store';
import { evaluateLeadReviewPriorityShadow } from '../../src/leads/ml/inference';
import {
  formatLeadsReportMarkdown,
  formatLeadsReportJson,
  formatLeadsReportSarif,
} from '../../src/leads/export/export';
import type { Lead, Masked } from '../../src/leads/types';

function makeBaseLead(overrides: Partial<Lead> = {}): Lead {
  return {
    id: 'LD-TEST-1',
    ruleId: 'ERR-001',
    family: 'F7',
    tier: 'observed',
    potential: 'high',
    confidence: 0.9,
    title: 'Sample Lead',
    needs: [],
    doesNotProve: [],
    evidence: {
      preview: 'Disclosed preview' as Masked<string>,
      location: 'https://app.example.com/api' as Masked<string>,
    },
    tags: [],
    scopeStatus: 'in-scope',
    timestamp: 1700000000000,
    origin: 'https://app.example.com',
    url: 'https://app.example.com/api',
    sourceSensor: 'S1',
    ...overrides,
  };
}

describe('Evidence Details & Sanitized Excerpt Contracts', () => {
  const storageMap: Record<string, unknown> = {};

  beforeEach(() => {
    for (const k of Object.keys(storageMap)) {
      delete storageMap[k];
    }
    (globalThis as unknown as { chrome: unknown }).chrome = {
      storage: {
        local: {
          get: (key: string) => Promise.resolve({ [key]: storageMap[key] }),
          set: (obj: Record<string, unknown>) => {
            Object.assign(storageMap, obj);
            return Promise.resolve();
          },
        },
      },
    };
  });

  it('sanitizes control characters, secrets, queries, and surrogate bounds in excerpts', () => {
    const rawCanary = 'CANARY_EXCERPT_TOKEN_987654';
    const raw =
      `Line1\x00\x07\r\n\tBearer superSecretBearerValue12345\n` +
      `url=https://user:pass@example.com/reset/abc123?token=${rawCanary}#fragmentSecret\n` +
      `ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456\n` +
      `${'x'.repeat(2100)}\uD83D\uDE00`;

    const res = sanitizeEvidenceExcerpt(raw);
    expect(res).toBeDefined();
    expect(res?.truncated).toBe(true);
    expect(res?.excerpt.length).toBeLessThanOrEqual(MAX_EVIDENCE_EXCERPT_CHARS);
    expect(res?.excerpt).not.toContain('\x00');
    expect(res?.excerpt).not.toContain('\x07');
    expect(res?.excerpt).not.toContain('superSecretBearerValue12345');
    expect(res?.excerpt).not.toContain(rawCanary);
    expect(res?.excerpt).not.toContain('fragmentSecret');
    expect(res?.excerpt).not.toContain('ABCDEFGHIJKLMNOPQRSTUVWXYZ123456');
    expect(res?.excerpt).toContain('[REDACTED]');
    // Verify no lone trailing high surrogate at truncation boundary
    const lastCode = res?.excerpt.charCodeAt((res?.excerpt.length ?? 1) - 1) ?? 0;
    expect(lastCode < 0xd800 || lastCode > 0xdbff).toBe(true);
  });

  it('marks short unsliced excerpts as not truncated and windowed excerpts as truncated', () => {
    const shortRes = sanitizeEvidenceExcerpt('Error at line 42 in controller');
    expect(shortRes).toEqual({
      excerpt: 'Error at line 42 in controller',
      truncated: false,
    });

    const source = `${'a'.repeat(500)}MATCH_HERE${'b'.repeat(500)}`;
    const winRes = extractSanitizedExcerptWindow(source, 500, 10, 40, 40);
    expect(winRes?.excerpt).toContain('MATCH_HERE');
    expect(winRes?.truncated).toBe(true);
  });

  it('populates sanitizedExcerpt on approved non-secret detectors and redacts embedded tokens', () => {
    const js = [
      'const auth = "Bearer verySecretHeaderToken9999";',
      'const cb = "https://app.example.com/cb?secret=TOPSECRET";',
      "fetch('/api/admin/users');",
      '//' + '# sourceMappingURL=app.js.map?token=LEAKEDMAP',
    ].join('\n');
    const epLeads = detectEndpoints(js, 'https://app.example.com/app.js', 'in-scope');
    expect(epLeads[0]?.evidence.sanitizedExcerpt).toContain('/api/admin/users');
    expect(epLeads[0]?.evidence.sanitizedExcerpt).not.toContain('verySecretHeaderToken9999');
    expect(epLeads[0]?.evidence.sanitizedExcerpt).not.toContain('TOPSECRET');

    const mapLeads = detectSourceMaps(js, {}, 'https://app.example.com/app.js', 'in-scope');
    expect(mapLeads[0]?.evidence.sanitizedExcerpt).toContain('sourceMappingURL');
    expect(mapLeads[0]?.evidence.sanitizedExcerpt).not.toContain('LEAKEDMAP');

    const body = `Traceback (most recent call last):\n  File "/srv/app/views.py", line 88, in index\n  api_key=RAW_SECRET_999\n`;
    const bodyLeads = detectBodyLeads(body, 'text/html', 'https://app.example.com/err', 'in-scope');
    expect(bodyLeads[0]?.evidence.sanitizedExcerpt).toContain('Traceback');
    expect(bodyLeads[0]?.evidence.sanitizedExcerpt).not.toContain('RAW_SECRET_999');

    const jsonExposure = JSON.stringify({ password_hash: 'secret_val', user: 'alice' });
    const apiLeads = detectBodyLeads(jsonExposure, 'application/json', 'https://app.example.com/me', 'in-scope');
    expect(apiLeads[0]?.ruleId).toBe('API-001');
    expect(apiLeads[0]?.evidence.sanitizedExcerpt).toBeUndefined();

    const reflectLeads = detectReflectedInput(
      '<div>Hello world reflection_canary</div>',
      { q: 'reflection_canary' },
      'https://app.example.com/search?q=reflection_canary',
      'in-scope',
    );
    expect(reflectLeads[0]?.evidence.sanitizedExcerpt).toContain('reflection_canary');

    const reconLeads = detectReconLeads(
      '<iframe src="https://embed.example.com/frame?token=FRAME_SECRET"></iframe>',
      'https://app.example.com/',
      'in-scope',
    );
    expect(reconLeads[0]?.evidence.sanitizedExcerpt).toContain('<iframe');
    expect(reconLeads[0]?.evidence.sanitizedExcerpt).not.toContain('FRAME_SECRET');

    const secretToken = ['ghp', '1234567890abcdefghijklmnopqrstuvwxyz'].join('_');
    const secLeads = detectSecrets(`const k = "${secretToken}";`, 'https://app.example.com/app.js', 'in-scope');
    expect(secLeads[0]?.family).toBe('F1');
    expect(secLeads[0]?.evidence.sanitizedExcerpt).toBeUndefined();
  });

  it('strips sanitizedExcerpt from F1 and API-001 in LeadStore and exports while exporting F7 safely', () => {
    const store = new LeadStore();
    const rawF1Secret = 'CANARY_FORCE_STRIPPED_SECRET_12345';
    const injectedF1 = makeBaseLead({
      id: 'LD-F1-INJECTED',
      ruleId: 'SEC-001',
      family: 'F1',
      evidence: {
        preview: 'ghp_...56 (len 40) [0123456789abcdef]' as Masked<string>,
        location: 'https://app.example.com/app.js' as Masked<string>,
        context: 'GitHub PAT',
        sanitizedExcerpt: `token=${rawF1Secret}`,
        excerptTruncated: true,
      },
    });
    const f7Lead = makeBaseLead({
      id: 'LD-F7-OK',
      ruleId: 'ERR-001',
      family: 'F7',
      evidence: {
        preview: 'Disclosed traceback' as Masked<string>,
        location: 'https://app.example.com/err' as Masked<string>,
        context: 'Detected traceback',
        sanitizedExcerpt: 'File "/app/main.py", line 10\n````\nBearer secretShouldRedact12345',
        excerptTruncated: false,
      },
    });

    store.addLead(injectedF1);
    store.addLead(f7Lead);
    const stored = store.getLeadsForOrigin('https://app.example.com');

    const storedF1 = stored.find((l) => l.id === 'LD-F1-INJECTED');
    expect(storedF1?.evidence.sanitizedExcerpt).toBeUndefined();
    expect(storedF1?.evidence.excerptTruncated).toBeUndefined();

    const storedF7 = stored.find((l) => l.id === 'LD-F7-OK');
    expect(storedF7?.evidence.sanitizedExcerpt).toContain('main.py');
    expect(storedF7?.evidence.sanitizedExcerpt).not.toContain('secretShouldRedact12345');

    const md = formatLeadsReportMarkdown([injectedF1, f7Lead]);
    expect(md).not.toContain(rawF1Secret);
    expect(md).not.toContain('secretShouldRedact12345');
    expect(md).toContain('**Sanitized Excerpt**');
    expect(md).toContain('`````text');

    const json = formatLeadsReportJson([injectedF1, f7Lead]);
    const parsed = JSON.parse(json) as Lead[];
    expect(parsed[0]?.evidence.sanitizedExcerpt).toBeUndefined();
    expect(parsed[1]?.evidence.sanitizedExcerpt).toContain('main.py');

    const sarif = formatLeadsReportSarif([f7Lead]);
    expect(sarif).not.toContain('sanitizedExcerpt');
  });

  it('builds safe disclosure view models with empty-details suppression and accurate notices', () => {
    const bareLead = makeBaseLead({
      id: 'LD-BARE',
      family: 'F2',
      ruleId: 'END-001',
      evidence: {
        preview: 'https://app.example.com/v1' as Masked<string>,
        location: 'https://app.example.com/app.js' as Masked<string>,
      },
    });
    expect(buildEvidenceDetailsViewModel(bareLead).hasDetails).toBe(false);

    // 1000-char context WITHOUT excerptTruncated must NOT invent a truncation notice
    const exact1000ContextLead = makeBaseLead({
      id: 'LD-CTX-1000',
      family: 'F6',
      ruleId: 'CORS-001',
      evidence: {
        preview: 'ACAO: *' as Masked<string>,
        location: 'https://app.example.com/api' as Masked<string>,
        context: 'C'.repeat(1000),
      },
    });
    const ctxVm = buildEvidenceDetailsViewModel(exact1000ContextLead);
    expect(ctxVm.hasDetails).toBe(true);
    expect(ctxVm.truncationNotice).toBeUndefined();

    // F1 lead always surfaces non-retention notice and never leaks injected excerpt
    const f1Lead = makeBaseLead({
      id: 'LD-F1-VIEW',
      family: 'F1',
      ruleId: 'SEC-001',
      evidence: {
        preview: 'sk_l...89 (len 32) [0123456789abcdef]' as Masked<string>,
        location: 'https://app.example.com/cfg.js' as Masked<string>,
        sanitizedExcerpt: 'MUST_NEVER_APPEAR',
      },
    });
    const f1Vm = buildEvidenceDetailsViewModel(f1Lead);
    expect(f1Vm.hasDetails).toBe(true);
    expect(f1Vm.secretNotice).toBe(SECRET_NOT_RETAINED_NOTICE);
    expect(f1Vm.items.some((i) => i.value.includes('MUST_NEVER_APPEAR'))).toBe(false);

    // Truncated non-secret excerpt emits truncation notice
    const truncatedLead = makeBaseLead({
      evidence: {
        preview: 'Stack trace' as Masked<string>,
        location: 'https://app.example.com/err' as Masked<string>,
        sanitizedExcerpt: 'Trace line 1\n<img src=x onerror=alert(1)>',
        excerptTruncated: true,
      },
    });
    const truncVm = buildEvidenceDetailsViewModel(truncatedLead);
    expect(truncVm.truncationNotice).toContain('2,000 characters');
    expect(truncVm.items.some((i) => i.label === 'Sanitized excerpt' && i.value.includes('<img src=x'))).toBe(true);

    // Unique DOM container IDs
    const id0 = buildEvidenceDetailsContainerId('LD-A:1/2', 0);
    const id1 = buildEvidenceDetailsContainerId('LD-A:1/2', 1);
    expect(id0).toBe('sp-lead-evidence-LD-A_1_2-0');
    expect(id1).toBe('sp-lead-evidence-LD-A_1_2-1');
    expect(id0).not.toBe(id1);

    // Explicit missing-excerpt message when non-F1 lead has context/names without sanitizedExcerpt
    expect(ctxVm.noExcerptNotice).toBe(NO_EXCERPT_RETAINED_NOTICE);
    expect(truncVm.noExcerptNotice).toBeUndefined();
    expect(f1Vm.noExcerptNotice).toBeUndefined();
  });

  it('verifies Phase 2 F1-F8 and Media evidence coverage matrix without exposing secrets', () => {
    // F4: OAuth & Forms produce safe excerpts; AUTH-004 storage key remains excerpt-free
    const authLeads = detectAuthLeads(
      {
        url: 'https://app.example.com/oauth/authorize?response_type=token&redirect_uri=https://evil.test&secret=OAUTH_CANARY',
        forms: [{ action: 'http://app.example.com/login?tok=FORM_CANARY', method: 'POST', inputs: [{ name: 'password', type: 'password' }] }],
        storageKeys: ['auth_token'],
      },
      'in-scope',
    );
    const oauthLead = authLeads.find((l) => l.ruleId === 'AUTH-001');
    const csrfLead = authLeads.find((l) => l.ruleId === 'AUTH-002');
    const storageLead = authLeads.find((l) => l.ruleId === 'AUTH-004');
    expect(oauthLead?.evidence.sanitizedExcerpt).toContain('OAuth URL:');
    expect(oauthLead?.evidence.sanitizedExcerpt).not.toContain('OAUTH_CANARY');
    expect(csrfLead?.evidence.sanitizedExcerpt).toContain('<form method="POST"');
    expect(csrfLead?.evidence.sanitizedExcerpt).not.toContain('FORM_CANARY');
    expect(storageLead).toBeDefined();
    expect(storageLead?.evidence.sanitizedExcerpt).toBeUndefined();
    if (storageLead !== undefined) {
      expect(buildEvidenceDetailsViewModel(storageLead).noExcerptNotice).toBe(NO_EXCERPT_RETAINED_NOTICE);
    }

    // F5: PAR-002 redirect & IDOR produce safe excerpts
    const paramLeads = detectParamLeads(
      'https://app.example.com/profile?next=https://evil.test&user_id=42',
      'in-scope',
    );
    expect(paramLeads.every((l) => typeof l.evidence.sanitizedExcerpt === 'string' && !l.evidence.sanitizedExcerpt.includes('evil.test'))).toBe(true);

    // F6: CORS, CSP-101, CAC-001, INF-002 produce safe header excerpts and redact Set-Cookie/Authorization
    const headerLeads = detectHeaderLeads(
      {
        'access-control-allow-origin': 'https://attacker.test',
        'access-control-allow-credentials': 'true',
        'cache-control': 'public, max-age=3600',
        'authorization': 'Bearer RAW_AUTH_CANARY_999',
        'x-powered-by': 'Express 4.19',
      },
      'https://app.example.com/api/me',
      'https://attacker.test',
      'in-scope',
    );
    const corsLead = headerLeads.find((l) => l.ruleId === 'COR-001');
    const cacLead = headerLeads.find((l) => l.ruleId === 'CAC-001');
    expect(corsLead?.evidence.sanitizedExcerpt).toContain('Access-Control-Allow-Origin');
    expect(cacLead?.evidence.sanitizedExcerpt).not.toContain('RAW_AUTH_CANARY_999');

    // F8: TECH-002 + MediaStore preserves sanitizedExcerpt safely
    const wpLeads = detectReconLeads('<link rel="stylesheet" href="/wp-content/themes/x/style.css?ver=CANARY">', 'https://app.example.com/', 'in-scope');
    const wpLead = wpLeads.find((l) => l.ruleId === 'TECH-002');
    expect(wpLead?.evidence.sanitizedExcerpt).toContain('wp-content');
    expect(wpLead?.evidence.sanitizedExcerpt).not.toContain('CANARY');

    const mediaStore = new MediaInventoryStore();
    mediaStore.ingestDocumentBatch({
      tabId: 10,
      origin: 'https://app.example.com',
      documentGeneration: 1,
      routeGeneration: 1,
      rawCandidateCount: 1,
      collectorDropped: 0,
      entries: [
        {
          variantHash: 'v1',
          lead: makeBaseLead({
            id: 'LD-MEDIA-1',
            ruleId: 'MEDIA-PDF-001',
            family: 'F8',
            subtype: 'media-resource',
            resourceClass: 'pdf',
            evidence: {
              preview: 'https://app.example.com/payroll.pdf' as Masked<string>,
              location: 'https://app.example.com/payroll.pdf' as Masked<string>,
              sanitizedExcerpt: 'Resource class: pdf\nurl=https://app.example.com/payroll.pdf?token=RAW_MEDIA_TOK',
            },
            mediaObservation: {
              mediaSpecVersion: '1.0',
              resourceClass: 'pdf',
              subtype: 'media-resource',
              observedVia: 'dom-attribute',
              observationKind: 'declared-reference',
              sourceName: 'href',
              sanitizedUrl: 'https://app.example.com/payroll.pdf',
              identity: '0123456789abcdef0123456789abcdef',
              variantCount: 1,
              evidenceStage: 'classified',
              hadQuery: true,
              sensitiveQueryKeyPresent: true,
              queryRedacted: true,
              signedUrlFamily: 'generic-token',
              evidenceStates: ['observed-in-page', 'declared-reference', 'access-not-checked'],
              scopeStatus: 'in-scope',
              documentGeneration: 1,
              routeGeneration: 1,
              observedAt: Date.now(),
              isBareImage: false,
              hasSensitiveContextClue: true,
            },
          }),
        },
      ],
    });
    const inv = mediaStore.getTabInventory(10, 'https://app.example.com', true);
    expect(inv.mediaLeads[0]?.evidence.sanitizedExcerpt).toContain('Resource class: pdf');
    expect(inv.mediaLeads[0]?.evidence.sanitizedExcerpt).not.toContain('RAW_MEDIA_TOK');
    if (inv.mediaLeads[0] !== undefined) {
      expect(
        buildEvidenceDetailsViewModel(inv.mediaLeads[0]).items.some(
          (i) => i.label === 'Sanitized resource metadata summary',
        ),
      ).toBe(true);
    }
  });

  it('hardens F5 reflection and F6 headers against adversarial canaries and covers all intentional no-excerpt rules', () => {
    // 1. Adversarial F5 reflected snippet with HTML, Unicode, control chars, nested URL query, Bearer & provider tokens
    const nestedSecret = 'CANARY_F5_NESTED_QUERY_999';
    const bearerCanary = 'CANARY_F5_BEARER_888';
    const ghpCanary = ['ghp', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'].join('_');
    const hostileHtml =
      `<div>\x00\x07\u2603 <script>alert(1)</script> q=reflect_probe ` +
      `https://next.example.com/cb?token=${nestedSecret} ` +
      `Bearer ${bearerCanary} ${ghpCanary}</div>`;
    const f5Adversarial = detectReflectedInput(
      hostileHtml,
      { q: 'reflect_probe' },
      'https://app.example.com/search?q=reflect_probe',
      'in-scope',
    );
    expect(f5Adversarial[0]?.evidence.context).not.toContain(nestedSecret);
    expect(f5Adversarial[0]?.evidence.context).not.toContain(bearerCanary);
    expect(f5Adversarial[0]?.evidence.context).not.toContain('\x00');
    expect(f5Adversarial[0]?.evidence.sanitizedExcerpt).not.toContain(nestedSecret);
    expect(f5Adversarial[0]?.evidence.sanitizedExcerpt).not.toContain(bearerCanary);
    expect(f5Adversarial[0]?.evidence.sanitizedExcerpt).not.toContain(ghpCanary);

    // 2. Adversarial F6 headers: x-debug-token, CSP nonce, internal location URL query, Auth/Set-Cookie
    const debugTokenCanary = 'CANARY_F6_DEBUG_TOK_777';
    const locQueryCanary = 'CANARY_F6_LOC_CODE_666';
    const cspNonceCanary = 'CANARY_F6_CSP_NONCE_555';
    const authHdrCanary = 'CANARY_F6_AUTH_444';
    const cookieCanary = 'CANARY_F6_COOKIE_333';

    const f6Leads = detectHeaderLeads(
      {
        'x-debug-token': debugTokenCanary,
        'location': `https://internal.corp/oauth/cb?code=${locQueryCanary}`,
        'content-security-policy': `script-src 'self' 'nonce-${cspNonceCanary}' https://cdn.jsdelivr.net https://unpkg.com`,
        'cache-control': 'public, max-age=60',
        'authorization': `Bearer ${authHdrCanary}`,
        'set-cookie': `sid=${cookieCanary}; HttpOnly`,
      },
      'https://app.example.com/api/v1',
      null,
      'in-scope',
    );
    for (const lead of f6Leads) {
      const serialized = JSON.stringify(lead);
      expect(serialized).not.toContain(debugTokenCanary);
      expect(serialized).not.toContain(locQueryCanary);
      expect(serialized).not.toContain(cspNonceCanary);
      expect(serialized).not.toContain(authHdrCanary);
      expect(serialized).not.toContain(cookieCanary);
    }

    const store = new LeadStore();
    for (const l of [...f5Adversarial, ...f6Leads]) {
      store.addLead(l);
    }
    const storedF6 = store.getLeadsForOrigin('https://app.example.com');
    const mdOut = formatLeadsReportMarkdown(storedF6);
    const jsonOut = formatLeadsReportJson(storedF6);
    const sarifOut = formatLeadsReportSarif(storedF6);
    for (const sink of [mdOut, jsonOut, sarifOut]) {
      expect(sink).not.toContain(debugTokenCanary);
      expect(sink).not.toContain(locQueryCanary);
      expect(sink).not.toContain(cspNonceCanary);
      expect(sink).not.toContain(authHdrCanary);
      expect(sink).not.toContain(cookieCanary);
      expect(sink).not.toContain(nestedSecret);
      expect(sink).not.toContain(bearerCanary);
      expect(sink).not.toContain(ghpCanary);
    }

    // 3. Complete rule matrix check for intentional no-excerpt rules: must remain discoverable with NO_EXCERPT_RETAINED_NOTICE
    const epChunkLeads = detectEndpoints('__webpack_require__.u(chunkId)', 'https://app.example.com/app.js', 'in-scope');
    const mapPayload = Buffer.from(JSON.stringify({ version: 3, sources: ['src/index.ts'] })).toString('base64');
    const mapLeads = detectSourceMaps(
      `// jQuery v3.6.0\n//${'# sourceMappingURL=data:application/json;base64,'}${mapPayload}`,
      {},
      'https://app.example.com/app.js',
      'in-scope',
    );
    const apiJsonLead = detectBodyLeads(
      JSON.stringify({ password_hash: 'secret_x' }),
      'application/json',
      'https://app.example.com/me',
      'in-scope',
    )[0];

    const intentionalNoExcerptLeads = [
      ...epChunkLeads.filter((l) => l.evidence.sanitizedExcerpt === undefined),
      ...mapLeads.filter((l) => l.evidence.sanitizedExcerpt === undefined),
      ...(apiJsonLead !== undefined ? [apiJsonLead] : []),
    ];
    expect(intentionalNoExcerptLeads.length).toBeGreaterThanOrEqual(3);
    for (const noExLead of intentionalNoExcerptLeads) {
      const vm = buildEvidenceDetailsViewModel(noExLead);
      expect(vm.hasDetails).toBe(true);
      expect(vm.noExcerptNotice).toBe(NO_EXCERPT_RETAINED_NOTICE);
    }

    // 4. Verify mlShadowAssessment is stripped / omitted from Markdown, JSON, and SARIF exports
    const shadowedLead = {
      ...makeBaseLead({ id: 'LD-EXPORT-SHADOW' }),
      mlShadowAssessment: evaluateLeadReviewPriorityShadow(makeBaseLead({ id: 'LD-EXPORT-SHADOW' })),
    };
    expect(shadowedLead.mlShadowAssessment).toBeDefined();
    for (const exported of [
      formatLeadsReportMarkdown([shadowedLead]),
      formatLeadsReportJson([shadowedLead]),
      formatLeadsReportSarif([shadowedLead]),
    ]) {
      expect(exported).not.toContain('mlShadowAssessment');
      expect(exported).not.toContain('ML shadow review hint');
    }
  });

  it('preserves valid future families (F9+) without coercing to F8 and rejects/isolates missing or malformed families', () => {
    const store = new LeadStore();

    const futureF9 = makeBaseLead({
      id: 'LD-F9-1',
      family: 'F9' as unknown as Lead['family'],
      ruleId: 'FUT-001',
    });
    const missingFam = {
      ...makeBaseLead({ id: 'LD-MISSING-FAM', ruleId: 'BAD-001' }),
      family: undefined as unknown as Lead['family'],
    };
    const malformedFam = {
      ...makeBaseLead({ id: 'LD-BAD-FAM', ruleId: 'BAD-002' }),
      family: 'not-a-family' as unknown as Lead['family'],
    };

    // LeadStore accepts known F1-F8 & forward-compatible F9+, while rejecting missing/malformed fail-closed
    expect(store.addLead(futureF9, 1)).toBe('LD-F9-1');
    expect(store.addLead(missingFam, 1)).toBeUndefined();
    expect(store.addLead(malformedFam, 1)).toBeUndefined();
    expect(store.getLead('LD-F9-1')?.family).toBe('F9');

    // Exports preserve F9 without coercing to F8 and report missing/malformed as 'unknown'
    const exportedJson = JSON.parse(formatLeadsReportJson([futureF9, missingFam, malformedFam])) as Array<{
      id: string;
      family: string;
    }>;
    expect(exportedJson.find((l) => l.id === 'LD-F9-1')?.family).toBe('F9');
    expect(exportedJson.find((l) => l.id === 'LD-MISSING-FAM')?.family).toBe('unknown');
    expect(exportedJson.find((l) => l.id === 'LD-BAD-FAM')?.family).toBe('unknown');

    expect(buildEvidenceDetailsViewModel(missingFam).provenance).not.toContain('F8');
  });
});


it('carries reviewed endpoint explanations through storage, UI and report formats', () => {
  const lead = detectEndpoints('fetch("/api/v2/status")', 'https://app.example.com/app.js', 'in-scope')
    .find(item => item.explain !== undefined);
  if (!lead?.explain) throw new Error('Fixture did not produce an explained endpoint');
  const text = lead.explain.observed;
  // Stored data can contain text outside the compile-time literal type.
  const untrusted: unknown = { ...lead, explain: { ...lead.explain, observed: 'UNREVIEWED_TEXT' } };
  const injected = untrusted as Lead;
  const store = new LeadStore();
  store.addLead(injected);
  expect(store.getLeadsForOrigin(lead.origin)[0]?.explain?.observed).toBe(text);
  expect(JSON.stringify(buildEvidenceDetailsViewModel(injected))).toContain(text);
  for (const formatter of [formatLeadsReportJson, formatLeadsReportMarkdown, formatLeadsReportSarif]) {
    expect(formatter([injected])).toContain(text);
    expect(formatter([injected])).not.toContain('UNREVIEWED_TEXT');
    const legacy = { ...lead };
    delete legacy.explain;
    expect(formatter([legacy])).not.toContain(text);
  }
});

it('requires an explicit reason for new false positives and keeps it out of evidence and exports', () => {
  const store = new LeadStore();
  const lead = makeBaseLead();
  store.addLead(lead);
  const original = store.getLead(lead.id)?.evidence;
  expect(store.updateLeadTriage(lead.id, 'false_positive')).toBe(false);
  expect(store.getLead(lead.id)?.triageState).toBeUndefined();
  expect(store.updateLeadTriage(lead.id, 'false_positive', undefined, 'wrong-context')).toBe(true);
  expect(store.getLead(lead.id)?.triageReason).toBe('wrong-context');
  expect(store.getLead(lead.id)?.evidence).toEqual(original);
  expect(formatLeadsReportJson(store.getLeadsForOrigin(lead.origin))).not.toContain('wrong-context');
  store.updateLeadTriage(lead.id, 'resolved');
  expect(store.getLead(lead.id)?.triageReason).toBeUndefined();
  const legacy = new LeadStore();
  legacy.addLead({ ...lead, triageState: 'false_positive' });
  expect(legacy.getLead(lead.id)?.triageState).toBe('false_positive');
});

it('limits structured explanations to a known rule, version and kind', () => {
  const lead = detectSecrets('DB_PASSWORD=t7YwN4jH9sD2fG6kL', 'https://app.example.com', 'in-scope')
    .find(item => item.ruleId === 'SEC-003');
  if (!lead?.explain) throw new Error('Expected an explained assignment');
  expect(readExplanation(lead.explain, 'ERR-001')).toBeUndefined();
  expect(readExplanation({ ...lead.explain, version: 2 }, lead.ruleId)).toBeUndefined();
  expect(readExplanation({ ...lead.explain, kind: 'unknown' }, lead.ruleId)).toBeUndefined();
  expect(formatLeadsReportMarkdown([lead])).toContain(lead.explain.notVerified);
  const trace = detectBodyLeads('Fatal error: test in app.php on line 45', 'text/html', 'https://app.example.com', 'in-scope');
  expect(trace.find(item => item.ruleId === 'ERR-001')?.explain?.kind).toBe('debug-signature');
});
