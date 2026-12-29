import { describe, it, expect, beforeEach, vi } from 'vitest';
import {
  handlePlanCredentialCheck,
  handleConfirmCredentialCheck,
  clearProposedPlans,
  onCredentialLivenessDisabled,
  getProposedPlanCount,
  MAX_PROPOSED_PLANS,
} from '../../src/background/credential-flow';
import { globalSecretCandidateStore } from '../../src/background/secret-candidate-store';
import { globalLeadStore } from '../../src/background/leads-handler';
import type { Lead } from '../../src/leads/types';
import { maskSecret, maskLocation } from '../../src/leads/sieve/mask';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';
import {
  formatLeadsReportMarkdown,
  formatLeadsReportJson,
  formatLeadsReportSarif,
} from '../../src/leads/export/export';

const sender = { url: 'chrome-extension://abcdef/src/sidepanel/sidepanel.html' };
const TOKEN = 'ghp_012345678901234567890123456789012345';
const TEST_SCOPE_PROFILES = [
  {
    id: 'prof-cred-test',
    name: 'Cred Test Scope',
    rules: [
      { id: 'r1', type: 'include' as const, pattern: '*.example.com' },
      { id: 'r2', type: 'include' as const, pattern: 'example.com' },
    ],
  },
];
const ENABLED_SETTINGS = {
  ...DEFAULT_SETTINGS,
  credentialLivenessEnabled: true,
  activeScopeProfileId: 'prof-cred-test',
  scopeProfiles: TEST_SCOPE_PROFILES,
};
const DISABLED_SETTINGS = {
  ...DEFAULT_SETTINGS,
  credentialLivenessEnabled: false,
  activeScopeProfileId: 'prof-cred-test',
  scopeProfiles: TEST_SCOPE_PROFILES,
};

const lead = (id: string, scopeStatus: Lead['scopeStatus']): Lead => ({
  id,
  ruleId: 'SEC-001',
  family: 'F1',
  tier: 'observed',
  potential: 'critical',
  confidence: 1,
  title: 'GitHub PAT Exposure',
  needs: ['verify scopes'],
  doesNotProve: [],
  evidence: { preview: maskSecret(TOKEN), location: maskLocation(`https://${id}.example.com/b.js`) },
  tags: ['github', 'secret'],
  scopeStatus,
  timestamp: Date.now(),
  origin: `https://${id}.example.com`,
  url: `https://${id}.example.com/b.js`,
  sourceSensor: 'S2',
});

describe('credential liveness authorization gate', () => {
  beforeEach(() => {
    clearProposedPlans();
    globalSecretCandidateStore.clear();
    globalLeadStore.clearAll();
  });

  it('refuses planning if credentialLivenessEnabled is false', async () => {
    globalLeadStore.addLead(lead('L-DISABLED', 'in-scope'));
    globalSecretCandidateStore.addCandidate('L-DISABLED', 'github', 'ghp', TOKEN);
    const plan = await handlePlanCredentialCheck('L-DISABLED', sender, { settings: DISABLED_SETTINGS });
    expect(plan.success).toBe(false);
    expect(plan.error).toMatch(/disabled in settings/i);
  });

  it('refuses confirmation if credentialLivenessEnabled is false and does not consume candidate or call fetch', async () => {
    globalLeadStore.addLead(lead('L-CONF-DISABLED', 'in-scope'));
    globalSecretCandidateStore.addCandidate('L-CONF-DISABLED', 'github', 'ghp', TOKEN);
    const plan = await handlePlanCredentialCheck('L-CONF-DISABLED', sender, { settings: ENABLED_SETTINGS });
    expect(plan.success).toBe(true);

    const fetchFn = vi.fn();
    const res = await handleConfirmCredentialCheck(
      {
        type: 'CONFIRM_CREDENTIAL_CHECK',
        leadId: 'L-CONF-DISABLED',
        planId: plan.plan?.planId ?? '',
        confirmedByUser: true,
        affirmAuthorized: true,
      } as never,
      sender,
      { fetchFn: fetchFn as never, checkPermission: () => Promise.resolve(true), settings: DISABLED_SETTINGS }
    );
    expect(res.success).toBe(false);
    expect(res.error).toMatch(/disabled in settings/i);
    expect(fetchFn).not.toHaveBeenCalled();
    expect(globalSecretCandidateStore.getCandidate('L-CONF-DISABLED')).toBeDefined();
  });

  it('clears all candidate entries and proposed plans on settings transition to disabled', async () => {
    globalLeadStore.addLead(lead('L-CLEAN', 'in-scope'));
    globalSecretCandidateStore.addCandidate('L-CLEAN', 'github', 'ghp', TOKEN);
    const plan = await handlePlanCredentialCheck('L-CLEAN', sender, { settings: ENABLED_SETTINGS });
    expect(plan.success).toBe(true);
    expect(globalSecretCandidateStore.getCandidate('L-CLEAN')).toBeDefined();
    expect(getProposedPlanCount()).toBe(1);

    onCredentialLivenessDisabled();

    expect(globalSecretCandidateStore.getCandidate('L-CLEAN')).toBeUndefined();
    expect(getProposedPlanCount()).toBe(0);
  });

  it('fails closed when chrome.permissions API is missing or unavailable', async () => {
    globalLeadStore.addLead(lead('L-NOPERM', 'in-scope'));
    globalSecretCandidateStore.addCandidate('L-NOPERM', 'github', 'ghp', TOKEN);
    const plan = await handlePlanCredentialCheck('L-NOPERM', sender, { settings: ENABLED_SETTINGS });
    expect(plan.success).toBe(true);

    const fetchFn = vi.fn();
    // Do not provide a checkPermission override; exercises defaultCheckPermission with no chrome.permissions
    const res = await handleConfirmCredentialCheck(
      {
        type: 'CONFIRM_CREDENTIAL_CHECK',
        leadId: 'L-NOPERM',
        planId: plan.plan?.planId ?? '',
        confirmedByUser: true,
        affirmAuthorized: true,
      } as never,
      sender,
      { fetchFn: fetchFn as never, settings: ENABLED_SETTINGS }
    );
    expect(res.success).toBe(false);
    expect(res.error).toMatch(/Host permission .* was denied or not granted/i);
    expect(fetchFn).not.toHaveBeenCalled();
    expect(globalSecretCandidateStore.getCandidate('L-NOPERM')).toBeDefined();
  });

  it('fails closed when permissions check throws an exception or returns false', async () => {
    globalLeadStore.addLead(lead('L-THROWS', 'in-scope'));
    globalSecretCandidateStore.addCandidate('L-THROWS', 'github', 'ghp', TOKEN);
    const plan = await handlePlanCredentialCheck('L-THROWS', sender, { settings: ENABLED_SETTINGS });
    expect(plan.success).toBe(true);

    const fetchFn = vi.fn();
    const res = await handleConfirmCredentialCheck(
      {
        type: 'CONFIRM_CREDENTIAL_CHECK',
        leadId: 'L-THROWS',
        planId: plan.plan?.planId ?? '',
        confirmedByUser: true,
        affirmAuthorized: true,
      } as never,
      sender,
      {
        fetchFn: fetchFn as never,
        checkPermission: () => Promise.reject(new Error('API error')),
        settings: ENABLED_SETTINGS,
      }
    );
    expect(res.success).toBe(false);
    expect(fetchFn).not.toHaveBeenCalled();
    expect(globalSecretCandidateStore.getCandidate('L-THROWS')).toBeDefined();
  });

  it('refuses planning when live target scope is unknown or out-of-scope even if lead.scopeStatus is stale in-scope (LEAD-01)', async () => {
    const unknownTargetLead = {
      ...lead('L1', 'in-scope'),
      origin: 'https://unmatched.other.test',
      url: 'https://unmatched.other.test/b.js',
    };
    globalLeadStore.addLead(unknownTargetLead);
    globalSecretCandidateStore.addCandidate('L1', 'github', 'ghp', TOKEN);

    const noProfileSettings = { ...DEFAULT_SETTINGS, credentialLivenessEnabled: true };
    const planNoProfile = await handlePlanCredentialCheck('L1', sender, { settings: noProfileSettings });
    expect(planNoProfile.success).toBe(false);
    expect(planNoProfile.error).toMatch(/in-scope/i);

    const planUnmatched = await handlePlanCredentialCheck('L1', sender, { settings: ENABLED_SETTINGS });
    expect(planUnmatched.success).toBe(false);
    expect(planUnmatched.error).toMatch(/in-scope/i);
    expect(globalSecretCandidateStore.getCandidate('L1')).toBeDefined();
  });

  it('aborts after planning and after async permission resolution if target scope changes, without consuming candidate (LEAD-01)', async () => {
    globalLeadStore.addLead(lead('L-SHIFT', 'in-scope'));
    globalSecretCandidateStore.addCandidate('L-SHIFT', 'github', 'ghp', TOKEN);

    const plan = await handlePlanCredentialCheck('L-SHIFT', sender, { settings: ENABLED_SETTINGS });
    expect(plan.success).toBe(true);
    const planId = plan.plan?.planId ?? '';

    const fetchFn = vi.fn();
    // Phase A: Scope changes between plan and confirm
    const outOfScopeSettings = {
      ...ENABLED_SETTINGS,
      scopeProfiles: [
        {
          id: 'prof-cred-test',
          name: 'Narrowed Scope',
          rules: [{ id: 'r1', type: 'include' as const, pattern: 'other.example.net' }],
        },
      ],
    };
    const shiftedRes = await handleConfirmCredentialCheck(
      {
        type: 'CONFIRM_CREDENTIAL_CHECK',
        leadId: 'L-SHIFT',
        planId,
        confirmedByUser: true,
        affirmAuthorized: true,
      } as never,
      sender,
      { fetchFn: fetchFn as never, checkPermission: () => Promise.resolve(true), settings: outOfScopeSettings }
    );
    expect(shiftedRes.success).toBe(false);
    expect(shiftedRes.error).toMatch(/in-scope/i);
    expect(fetchFn).not.toHaveBeenCalled();
    expect(globalSecretCandidateStore.getCandidate('L-SHIFT')).toBeDefined();

    // Phase B: Scope was valid initially, then changed DURING async permission approval
    let calls = 0;
    const asyncSettings = () => {
      calls++;
      return Promise.resolve(calls === 1 ? ENABLED_SETTINGS : outOfScopeSettings);
    };
    const midFlightRes = await handleConfirmCredentialCheck(
      {
        type: 'CONFIRM_CREDENTIAL_CHECK',
        leadId: 'L-SHIFT',
        planId,
        confirmedByUser: true,
        affirmAuthorized: true,
      } as never,
      sender,
      { fetchFn: fetchFn as never, checkPermission: () => Promise.resolve(true), getSettings: asyncSettings }
    );
    expect(midFlightRes.success).toBe(false);
    expect(midFlightRes.error).toMatch(/changed before execution/i);
    expect(fetchFn).not.toHaveBeenCalled();
    expect(globalSecretCandidateStore.getCandidate('L-SHIFT')).toBeDefined();
  });

  it('plan ids are unpredictable and carry no timestamp', async () => {
    globalLeadStore.addLead(lead('L2', 'in-scope'));
    globalSecretCandidateStore.addCandidate('L2', 'github', 'ghp', TOKEN);
    const a = await handlePlanCredentialCheck('L2', sender, { settings: ENABLED_SETTINGS });
    expect(a.plan?.planId).toMatch(/^plan-[0-9a-f]{8}-[0-9a-f]{4}-/);
  });

  it('replaces any existing plan for the same lead so only the latest plan is valid', async () => {
    globalLeadStore.addLead(lead('L-REPLACE', 'in-scope'));
    globalSecretCandidateStore.addCandidate('L-REPLACE', 'github', 'ghp', TOKEN);

    const first = await handlePlanCredentialCheck('L-REPLACE', sender, { settings: ENABLED_SETTINGS });
    expect(first.success).toBe(true);
    const firstPlanId = first.plan?.planId ?? '';

    const second = await handlePlanCredentialCheck('L-REPLACE', sender, { settings: ENABLED_SETTINGS });
    expect(second.success).toBe(true);
    const secondPlanId = second.plan?.planId ?? '';

    expect(firstPlanId).not.toBe(secondPlanId);
    expect(getProposedPlanCount()).toBe(1);

    // Attempting to confirm the superseded first plan must fail
    const fetchFn = vi.fn();
    const staleRes = await handleConfirmCredentialCheck(
      {
        type: 'CONFIRM_CREDENTIAL_CHECK',
        leadId: 'L-REPLACE',
        planId: firstPlanId,
        confirmedByUser: true,
        affirmAuthorized: true,
      } as never,
      sender,
      { fetchFn: fetchFn as never, checkPermission: () => Promise.resolve(true), settings: ENABLED_SETTINGS }
    );
    expect(staleRes.success).toBe(false);
    expect(staleRes.error).toContain('Invalid or expired plan');
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('bounds pending plans capacity to MAX_PROPOSED_PLANS by evicting oldest plans', async () => {
    expect(MAX_PROPOSED_PLANS).toBe(50);

    const planIds: string[] = [];
    for (let i = 0; i < 55; i++) {
      const id = `L-CAP-${i}`;
      globalLeadStore.addLead(lead(id, 'in-scope'));
      globalSecretCandidateStore.addCandidate(id, 'github', 'ghp', TOKEN);
      const res = await handlePlanCredentialCheck(id, sender, { settings: ENABLED_SETTINGS });
      expect(res.success).toBe(true);
      if (res.plan?.planId !== undefined && res.plan.planId.length > 0) {
        planIds.push(res.plan.planId);
      }
    }

    expect(getProposedPlanCount()).toBe(50);

    // First 5 plans should have been evicted (oldest FIFO)
    const fetchFn = vi.fn();
    for (let i = 0; i < 5; i++) {
      const evictedPlanId = planIds[i] ?? '';
      const res = await handleConfirmCredentialCheck(
        {
          type: 'CONFIRM_CREDENTIAL_CHECK',
          leadId: `L-CAP-${i}`,
          planId: evictedPlanId,
          confirmedByUser: true,
          affirmAuthorized: true,
        } as never,
        sender,
        { fetchFn: fetchFn as never, checkPermission: () => Promise.resolve(true), settings: ENABLED_SETTINGS }
      );
      expect(res.success).toBe(false);
      expect(res.error).toContain('Invalid or expired plan');
    }

    // The 55th plan should still be present
    const latestPlanId = planIds[54] ?? '';
    const validRes = await handleConfirmCredentialCheck(
      {
        type: 'CONFIRM_CREDENTIAL_CHECK',
        leadId: 'L-CAP-54',
        planId: latestPlanId,
        confirmedByUser: true,
        affirmAuthorized: true,
      } as never,
      sender,
      {
        fetchFn: () => Promise.resolve(new Response('{}', { status: 200 })),
        checkPermission: () => Promise.resolve(true),
        settings: ENABLED_SETTINGS,
      }
    );
    expect(validRes.success).toBe(true);
  });

  it('raw fetch exception containing synthetic token appears nowhere in returned result, stored lead, or exports', async () => {
    const leakLeadId = 'L-LEAK-TEST';
    const syntheticToken = 'ghp_leakedtokenstring123456789012345678';
    globalLeadStore.addLead(lead(leakLeadId, 'in-scope'));
    globalSecretCandidateStore.addCandidate(leakLeadId, 'github', 'ghp', syntheticToken);

    const planRes = await handlePlanCredentialCheck(leakLeadId, sender, { settings: ENABLED_SETTINGS });
    expect(planRes.success).toBe(true);

    const mockFetch = vi.fn().mockRejectedValue(
      new Error(`network failed for Authorization Bearer ${syntheticToken}`)
    );

    const confirmRes = await handleConfirmCredentialCheck(
      {
        type: 'CONFIRM_CREDENTIAL_CHECK',
        leadId: leakLeadId,
        planId: planRes.plan?.planId ?? '',
        confirmedByUser: true,
        affirmAuthorized: true,
      } as never,
      sender,
      {
        fetchFn: mockFetch as never,
        checkPermission: () => Promise.resolve(true),
        settings: ENABLED_SETTINGS,
      }
    );

    // 1. Returned immediate result must be successful response with 'unknown' check status and fixed details
    expect(confirmRes.success).toBe(true);
    expect(confirmRes.result?.status).toBe('unknown');
    expect(confirmRes.result?.details).toBe('Provider check failed due to a network error.');
    expect(confirmRes.result?.details).not.toContain(syntheticToken);
    expect(confirmRes.result?.details).not.toContain('Authorization');
    expect(confirmRes.result?.details).not.toContain('Bearer');

    // 2. Stored lead in background lead store
    const stored = globalLeadStore.getLead(leakLeadId);
    expect(stored).toBeDefined();
    expect(stored?.credentialCheck?.details).toBe('Provider check failed due to a network error.');
    expect(stored?.credentialCheck?.details).not.toContain(syntheticToken);

    // 3. User-facing export outputs (Markdown, JSON, SARIF)
    expect(stored).toBeDefined();
    if (stored !== undefined) {
      const mdReport = formatLeadsReportMarkdown([stored]);
      expect(mdReport).not.toContain(syntheticToken);
      expect(mdReport).not.toContain('Authorization Bearer');

      const jsonReport = formatLeadsReportJson([stored]);
      expect(jsonReport).not.toContain(syntheticToken);
      expect(jsonReport).not.toContain('Authorization Bearer');

      const sarifReport = formatLeadsReportSarif([stored]);
      expect(sarifReport).not.toContain(syntheticToken);
      expect(sarifReport).not.toContain('Authorization Bearer');
    }
  });
});
