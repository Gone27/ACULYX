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
} from '../../src/leads/sieve/evidence-details';
import { detectEndpoints } from '../../src/leads/detectors/f2-endpoints';
import { detectSourceMaps } from '../../src/leads/detectors/f3-sourcemaps';
import { detectReflectedInput } from '../../src/leads/detectors/f5-params';
import { detectBodyLeads } from '../../src/leads/detectors/f7-body';
import { detectReconLeads } from '../../src/leads/detectors/f8-recon';
import { detectSecrets } from '../../src/leads/detectors/f1-secrets';
import { LeadStore } from '../../src/leads/store/lead-store';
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
  });
});
