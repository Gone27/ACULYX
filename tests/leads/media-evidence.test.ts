import { describe, it, expect, beforeEach, vi } from 'vitest';
import {
  handleDomLeadsCollected,
  recordMediaResponseHint,
  clearMediaResponseHintsForTab,
} from '../../src/background/leads-handler';
import { globalMediaStore, globalLeadStore } from '../../src/leads';
import { buildEvidenceDetailsViewModel } from '../../src/leads/sieve/evidence-details';
import { DEFAULT_SETTINGS } from '../../src/shared/constants';
import type { SettingsV2 } from '../../src/shared/types';
import type { DomLeadsCollectedMessage } from '../../src/shared/messaging';
import { clearTabGenerations } from '../../src/background/generations';
import { incognitoTabIds } from '../../src/background/capture';
import { clearReconMemory } from '../../src/leads/store/recon-store';

describe('Media Producer Excerpt & Redaction Regression Coverage', () => {
  beforeEach(async () => {
    await clearReconMemory();
    globalLeadStore.clearAll();
    globalMediaStore.clearAll();
    clearTabGenerations();
    clearMediaResponseHintsForTab(77);
    incognitoTabIds.clear();
    vi.clearAllMocks();
  });

  const activeSettings: SettingsV2 = {
    ...DEFAULT_SETTINGS,
    monitoringMode: 'all-sites',
    leadsEnabled: false,
    mediaDetectionEnabled: true,
  };

  it('produces metadata-only sanitizedExcerpt on actual handler mediaLeads and redacts query/fragment canaries', async () => {
    const queryCanary = 'CANARY_AWS_SIGNATURE_987654';
    const fragCanary = 'CANARY_FRAGMENT_SECRET_321';

    recordMediaResponseHint(77, {
      url: `https://example.com/private/Q4-Payroll.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=${queryCanary}#${fragCanary}`,
      mimeType: 'application/pdf',
      contentLengthBucket: 'medium',
    });

    const msg: DomLeadsCollectedMessage = {
      type: 'DOM_LEADS_COLLECTED',
      tabId: 77,
      url: 'https://example.com/portal',
      origin: 'https://example.com',
      data: {
        forms: [],
        iframes: [],
        scripts: [],
        links: [],
        metaTags: [],
        comments: [],
        hydrationGlobals: {},
        resourceTiming: [],
        storageKeyNames: { localStorage: [], sessionStorage: [] },
        mediaObservations: {
          mediaSpecVersion: '1.0',
          rawCandidateCount: 1,
          droppedAtCollector: 0,
          documentGeneration: 1,
          routeGeneration: 1,
          candidates: [
            {
              rawUrl: `https://example.com/private/Q4-Payroll.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=${queryCanary}#${fragCanary}`,
              observedVia: 'dom-attribute',
              observationKind: 'declared-reference',
              sourceName: 'href',
            },
          ],
        },
      },
    };

    const state = await handleDomLeadsCollected(msg, activeSettings);
    expect(state.mediaLeads).toHaveLength(1);

    const mediaLead = state.mediaLeads?.[0];
    // ML shadow mode defaults to opt-in (false): no mlShadowAssessment attached unless explicitly enabled
    expect(mediaLead?.mlShadowAssessment).toBeUndefined();
    expect(mediaLead).toBeDefined();
    expect(mediaLead?.evidence.preview).not.toContain(queryCanary);
    expect(mediaLead?.evidence.location).not.toContain(queryCanary);
    expect(mediaLead?.evidence.sanitizedExcerpt).toContain('Resource class: pdf');
    expect(mediaLead?.evidence.sanitizedExcerpt).toContain('Query/Token Clues: aws-sigv4 (query values redacted)');
    expect(mediaLead?.evidence.sanitizedExcerpt).toContain('MIME: application/pdf');
    expect(mediaLead?.evidence.sanitizedExcerpt).not.toContain(queryCanary);
    expect(mediaLead?.evidence.sanitizedExcerpt).not.toContain(fragCanary);
    expect(mediaLead?.evidence.excerptTruncated).toBeUndefined();

    if (mediaLead !== undefined) {
      const vm = buildEvidenceDetailsViewModel(mediaLead);
      expect(vm.hasDetails).toBe(true);
      expect(vm.items.some((i) => i.label === 'Sanitized resource metadata summary')).toBe(true);
      expect(vm.items.some((i) => i.label === 'Sanitized excerpt')).toBe(false);
      expect(vm.truncationNotice).toBeUndefined();
      expect(vm.provenance).toContain('Rule: MEDIA-');
    }
  });
});
