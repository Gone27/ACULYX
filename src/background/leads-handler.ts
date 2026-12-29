/**
 * leads-handler.ts
 *
 * Coordinates Lead Radar sensors (S1 WebRequest, S2 DOM Collector, S3 Main-World Hooks, S4 DevTools),
 * evaluates detector rules (F1-F8), runs vulnerability chains (CH-001..CH-007),
 * computes ranking, and orchestrates LeadStore & ReconStore persistence.
 */

import { globalEphemeralSnapshotBuffer } from '../shared/reporting/feature-snapshot';
import { getExplanationForRule } from '../leads/explanation';
import {
  globalLeadStore,
  globalMediaStore,
  recordHost,
  recordParam,
  recordEndpoint,
  recordBucket,
} from '../leads';
export { globalLeadStore, globalMediaStore };
import {
  classifyMediaCandidate,
  buildObservationSummary,
  evaluateMediaRules,
} from '../leads/detectors/media-classifier';
import {
  correlateMediaObservations,
  sanitizeLinkCandidateUrl,
  type MediaCorrelationEntry,
} from '../leads/detectors/media-correlation';
import {
  MEDIA_LIMITS,
  MEDIA_SPEC_VERSION,
  VALID_MEDIA_OBSERVED_VIA,
  VALID_MEDIA_OBSERVATION_KINDS,
  type DomResourceCollectionPayload,
  type MediaQuotaBucket,
  type MediaResponseMetadataHint,
  type RawDomResourceCandidate,
} from '../leads/media-contracts';
import { sanitizeUrlForStorage } from '../rules/utils';
import { detectSecrets, type SecretCandidateEmit } from '../leads/detectors/f1-secrets';
import { globalSecretCandidateStore } from './secret-candidate-store';
import { detectEndpoints } from '../leads/detectors/f2-endpoints';
import { detectSourceMaps } from '../leads/detectors/f3-sourcemaps';
import { detectAuthLeads } from '../leads/detectors/f4-auth';
import { detectParamLeads, classifyParamName } from '../leads/detectors/f5-params';
import { detectReconLeads } from '../leads/detectors/f8-recon';
import { evaluateChains } from '../leads/chains/chains';
import { rankLeads } from '../leads/ranking/ranking';
import {
  executeHunterProbe,
  executeHunterProbeWithBody,
  executeHunterCorsProbe,
} from '../leads/hunter/hunter';
import { applyPassiveVerdicts, verifyLeadActive, type ApprovedProbePlan } from '../leads/verify';
import { executeAuthComparison, type AuthComparisonInput } from '../leads/verify/auth-comparison';
import { isHunterModeActive } from '../shared/hunter-mode';
import { PermissionsService } from './permissions';
import { applyShadowMlToLeads } from '../leads/ml/inference';
import { maskSecret, maskLocation } from '../leads/sieve/mask';
import { ScopeEngine } from '../shared/scope/engine';
import { originFromUrl } from '../rules/utils';
import { canCollectForTab, canCollectMediaForTab } from './capture-policy';
import { incognitoTabIds } from './capture';
import type {
  Lead,
  HunterProbeRequest,
  HunterLedgerEntry,
  HunterConfig,
  CloudBucketProvider,
  LeadVerdict,
} from '../leads/types';
import {
  S3_ALLOWED_SINKS,
  S3_ALLOWED_SOURCE_CATEGORIES,
  type DomLeadsCollectedMessage,
  type MainWorldLeadsEventMessage,
  type LeadStateUpdateMessage,
} from '../shared/messaging';
import type { SettingsV2 } from '../shared/types';

// Wire LeadStore eviction to background ephemeral candidate store
globalLeadStore.onLeadRemoved = (leadId) => {
  globalEphemeralSnapshotBuffer.forgetRecord(leadId);
  globalSecretCandidateStore.removeCandidate(leadId);
};
globalLeadStore.onCleared = () => {
  globalEphemeralSnapshotBuffer.clearAll();
  globalSecretCandidateStore.clear();
};

function ingestSecretLeads(
  leads: Lead[],
  candidates: Map<string, SecretCandidateEmit>,
  tabId: number | undefined,
  settings: SettingsV2,
  scopeStatus: Lead['scopeStatus']
): void {
  for (const lead of leads) {
    const incomingId = lead.id;
    const survivingId = globalLeadStore.addLead(lead, tabId);
    const cand = candidates.get(incomingId);
    if (
      cand !== undefined &&
      survivingId !== undefined &&
      survivingId.length > 0 &&
      settings.credentialLivenessEnabled === true &&
      scopeStatus !== 'out-of-scope'
    ) {
      globalSecretCandidateStore.addCandidate(
        survivingId,
        cand.provider,
        cand.tokenFamily,
        cand.rawToken
      );
    }
  }
}


let leadCounter = 0;
function nextId(prefix: string): string {
  leadCounter++;
  return `LD-${prefix}-${Date.now().toString(36)}-${leadCounter}`;
}

export function resolveScopeStatus(
  targetUrl: string,
  settings: SettingsV2
): Lead['scopeStatus'] {
  if (
    typeof settings.activeScopeProfileId === 'string' &&
    settings.activeScopeProfileId.length > 0 &&
    settings.scopeProfiles !== undefined &&
    settings.scopeProfiles.length > 0
  ) {
    const profile = settings.scopeProfiles.find((p) => p.id === settings.activeScopeProfileId);
    if (profile !== undefined) {
      const engine = new ScopeEngine(profile);
      const res = engine.evaluate(targetUrl);
      return res.status;
    }
  }
  return 'unknown';
}

async function hasHunterTargetPermission(url: string): Promise<boolean> {
  if (typeof chrome === 'undefined' || typeof chrome.permissions?.contains !== 'function') {
    return true;
  }
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }
    return await PermissionsService.hasPermissionForOrigin(parsed.origin);
  } catch {
    return false;
  }
}

/** Perform two explicitly authorized, read-only comparisons without storing Authorization values. */
export async function handleAuthComparison(input: AuthComparisonInput, settings: SettingsV2) {
  if (!isHunterModeActive(settings)) {
    return {
      status: 'blocked' as const,
      note: 'Blocked: ACULYX is in Normal mode. Switch to Hunter mode before running Account A/B comparisons.',
    };
  }
  if (!(await hasHunterTargetPermission(input.targetUrl))) {
    return {
      status: 'blocked' as const,
      note: 'Blocked: Browser host permission is not granted for this target origin.',
    };
  }
  return executeAuthComparison(input, {
    resolveScope: (url) => resolveScopeStatus(url, settings),
    hunterEnabled: true,
  });
}

/**
 * S1: Sensor 1 parameter harvesting handler.
 * Called when URLs with query parameters are observed in WebRequest listeners.
 */
export async function handleParamHarvest(
  rawUrl: string,
  paramNames: string[],
  tabId?: number,
  settings?: SettingsV2
): Promise<void> {
  let origin = 'https://unknown';
  let hostname = 'unknown';
  try {
    const parsed = new URL(rawUrl);
    origin = parsed.origin;
    hostname = parsed.hostname;
  } catch {
    return;
  }

  const scopeStatus = settings ? resolveScopeStatus(rawUrl, settings) : 'unknown';

  // Issue 4: Fail-closed scope gate — discard out-of-scope data from recon and persistent leads
  if (scopeStatus === 'out-of-scope') {
    return;
  }

  // 1. Record Host in Recon
  await recordHost({
    hostname,
    scopeStatus,
    discoveredVia: 'query-param',
    firstSeen: Date.now(),
    lastSeen: Date.now(),
  });

  // 2. Record Parameters in Recon
  for (const name of paramNames) {
    const category = classifyParamName(name);
    await recordParam({
      name,
      category,
      origin,
      contexts: ['query'],
      scopeStatus,
    });
  }

  // 3. Evaluate Parameter leads (PAR-002, etc.)
  const paramLeads = detectParamLeads(rawUrl, scopeStatus);
  for (const lead of paramLeads) {
    globalLeadStore.addLead(lead, tabId);
  }
}

/**
 * S2: Sensor 2 DOM collection handler.
 * Receives full client-side DOM collection payload from dom-collector content script.
 */
export async function handleDomLeadsCollected(
  msg: DomLeadsCollectedMessage,
  settings: SettingsV2,
  current: () => boolean = () => true,
): Promise<LeadStateUpdateMessage> {
  const { url, origin, data, tabId } = msg;

  // Authoritative monitoring & capture policy gate: Lead Radar and Media Inventory are independently switchable
  const leadsAllowed = canCollectForTab(tabId ?? -1, url, { settings, generation: msg.generation });
  const mediaAllowed = canCollectMediaForTab(tabId ?? -1, url, { settings, generation: msg.generation });
  if (!current() || (!leadsAllowed && !mediaAllowed)) {
    return {
      type: 'LEAD_STATE_UPDATE',
      tabId: tabId ?? -1,
      origin,
      leads: [],
      activeChains: [],
      stats: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    };
  }

  const scopeStatus = resolveScopeStatus(url, settings);
  const hasConfiguredProfile =
    typeof settings.activeScopeProfileId === 'string' && settings.activeScopeProfileId.length > 0;

  // Fail-closed scope gate: discard out-of-scope, plus unknown targets whenever an active scope profile is configured
  if (scopeStatus === 'out-of-scope' || (hasConfiguredProfile && scopeStatus !== 'in-scope')) {
    return {
      type: 'LEAD_STATE_UPDATE',
      tabId,
      origin,
      leads: [],
      activeChains: [],
      stats: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    };
  }

  let hostname = '';
  try {
    hostname = new URL(url).hostname;
  } catch {
    hostname = origin;
  }

  if (leadsAllowed) {
    // 1. Record main host in Recon
    await recordHost({
      hostname,
      scopeStatus,
      discoveredVia: 'dom-scan',
      firstSeen: Date.now(),
      lastSeen: Date.now(),
    });
    if (!current()) throw new Error('Collection cancelled');

  // 2. Analyze Forms
  if (data.forms !== undefined && data.forms.length > 0) {
    const authLeads = detectAuthLeads(
      {
        url,
        forms: data.forms.map((f) => ({
          action: f.action,
          method: f.method,
          inputs: f.inputs !== undefined
            ? f.inputs.map((i) => ({ name: i.name, type: i.type }))
            : f.inputNames.map((n) => ({ name: n })),
        })),
        storageKeys: data.storageKeyNames.localStorage,
      },
      scopeStatus
    );

    for (const lead of authLeads) {
      globalLeadStore.addLead(lead, tabId);
    }

    for (const f of data.forms) {
      const formUrl = typeof f.action === 'string' && f.action.length > 0 ? f.action : url;
      const formOrigin = originFromUrl(formUrl) ?? origin;
      const formScope = typeof f.action === 'string' && f.action.length > 0
        ? resolveScopeStatus(f.action, settings)
        : scopeStatus;

      if (typeof f.action === 'string' && f.action.length > 0) {
        const maskedAct = maskLocation(f.action);
        await recordEndpoint({
          path: maskedAct.length > 0 ? maskedAct : f.action,
          origin: formOrigin,
          method: f.method,
          tags: ['form'],
          scopeStatus: formScope,
        });
        if (!current()) throw new Error('Collection cancelled');
      }
      for (const inputName of f.inputNames) {
        const cat = classifyParamName(inputName);
        await recordParam({
          name: inputName,
          category: cat,
          origin: formOrigin,
          contexts: ['form-input'],
          scopeStatus: formScope,
        });
        if (!current()) throw new Error('Collection cancelled');
      }
    }
  }

  // 3. Analyze Scripts (Secrets, Endpoints, SourceMaps)
  if (data.scripts !== undefined && data.scripts.length > 0) {
    for (const script of data.scripts) {
      const scriptUrl = typeof script.src === 'string' && script.src.length > 0 ? script.src : url;
      // Independent scope classification for scripts (prevents external CDNs/scripts inheriting top-level in-scope)
      const scriptScope = typeof script.src === 'string' && script.src.length > 0
        ? resolveScopeStatus(script.src, settings)
        : scopeStatus;

      if (typeof script.src === 'string' && script.src.length > 0) {
        try {
          const sHost = new URL(script.src).hostname;
          if (sHost !== hostname) {
            await recordHost({
              hostname: sHost,
              scopeStatus: scriptScope,
              discoveredVia: 'script-src',
              firstSeen: Date.now(),
              lastSeen: Date.now(),
            });
          }
        } catch {
          // Ignore URL parse error
        }
        if (!current()) throw new Error('Collection cancelled');
      }

      if (typeof script.inlineContent === 'string' && script.inlineContent.length > 0) {
        // F1: Secrets evaluated with script's own scope
        const secretCandidates = new Map<string, SecretCandidateEmit>();
        const secretLeads = detectSecrets(script.inlineContent, scriptUrl, scriptScope, (c) => {
          secretCandidates.set(c.leadId, c);
        });
        ingestSecretLeads(secretLeads, secretCandidates, tabId, settings, scriptScope);

        // F2: Endpoints evaluated with script's own scope
        const endpointLeads = detectEndpoints(script.inlineContent, scriptUrl, scriptScope);
        for (const lead of endpointLeads) {
          globalLeadStore.addLead(lead, tabId);
          if (lead.evidence.extractedNames !== undefined) {
            for (const ep of lead.evidence.extractedNames) {
              await recordEndpoint({
                path: ep,
                origin: originFromUrl(scriptUrl) ?? origin,
                tags: ['script-harvested'],
                scopeStatus: scriptScope,
              });
              if (!current()) throw new Error('Collection cancelled');
            }
          }
        }

        // F3: Source Maps evaluated with script's own scope
        const sourceMapLeads = detectSourceMaps(script.inlineContent, {}, scriptUrl, scriptScope);
        for (const lead of sourceMapLeads) {
          globalLeadStore.addLead(lead, tabId);
        }
      }

      if (typeof script.sourceMappingURL === 'string' && script.sourceMappingURL.length > 0 && !script.sourceMappingURL.startsWith('data:')) {
        const maskedScriptUrl = maskLocation(scriptUrl);
        const maskedSmUrl = maskLocation(script.sourceMappingURL);
        const smLead: Lead = {
          id: nextId('MAP-REF'),
          ruleId: 'MAP-001',
          family: 'F3',
          tier: 'observed',
          potential: 'low',
          confidence: 0.95,
          title: maskedSmUrl.length > 0
            ? `JavaScript Source Map Reference Detected: ${maskedSmUrl}`
            : 'JavaScript Source Map Reference Detected',
          needs: ['fetch .map file to inspect original TypeScript/JavaScript source code'],
          doesNotProve: ['source map is accessible without authorization'],
          evidence: {
            preview: maskedSmUrl.length > 0 ? maskedSmUrl : maskSecret(script.sourceMappingURL),
            location: maskLocation(scriptUrl),
            context: `Found sourceMappingURL in script tag`,
          },
          tags: ['sourcemap', 'source-code', 'recon'],
          scopeStatus: scriptScope,
          timestamp: Date.now(),
          origin: originFromUrl(scriptUrl) ?? origin,
          url: maskedScriptUrl.length > 0 ? maskedScriptUrl : scriptUrl,
          sourceSensor: 'S2',
        };
        globalLeadStore.addLead(smLead, tabId);
      }
    }
  }

  // 4. Analyze Iframes (IFR-001)
  if (data.iframes !== undefined && data.iframes.length > 0) {
    for (const iframe of data.iframes) {
      // Independent scope classification for embedded iframe origins
      const iframeScope = typeof iframe.src === 'string' && iframe.src.length > 0
        ? resolveScopeStatus(iframe.src, settings)
        : scopeStatus;

      if (typeof iframe.src === 'string' && iframe.src.length > 0) {
        try {
          const ifHost = new URL(iframe.src).hostname;
          if (ifHost !== hostname) {
            await recordHost({
              hostname: ifHost,
              scopeStatus: iframeScope,
              discoveredVia: 'iframe-src',
              firstSeen: Date.now(),
              lastSeen: Date.now(),
            });
          }
        } catch {
          // Ignore
        }
        if (!current()) throw new Error('Collection cancelled');
      }

      const hasScripts = typeof iframe.sandbox === 'string' && iframe.sandbox.includes('allow-scripts');
      const hasSameOrigin = typeof iframe.sandbox === 'string' && iframe.sandbox.includes('allow-same-origin');
      if (iframe.sandbox === undefined || iframe.sandbox === '' || (hasScripts && hasSameOrigin)) {
        const maskedUrl = maskLocation(url);
        const iframeSrc = typeof iframe.src === 'string' && iframe.src.length > 0 ? iframe.src : 'inline';
        const ifrLead: Lead = {
          id: nextId('IFR-PERM'),
          ruleId: 'IFR-001',
          family: 'F8',
          tier: 'observed',
          potential: 'low',
          confidence: 0.85,
          title: `Iframe Embed Without Strict Sandbox Isolation (${iframeSrc})`,
          needs: ['verify whether embedded content is untrusted and can execute scripts'],
          doesNotProve: ['clickjacking or iframe escape'],
          evidence: {
            preview: maskSecret(iframeSrc),
            location: maskLocation(url),
            context: `sandbox="${typeof iframe.sandbox === 'string' ? iframe.sandbox : 'none'}", allow="${typeof iframe.allow === 'string' ? iframe.allow : 'none'}"`,
          },
          tags: ['iframe', 'sandbox', 'cross-origin'],
          scopeStatus: iframeScope,
          timestamp: Date.now(),
          origin,
          url: maskedUrl.length > 0 ? maskedUrl : url,
          sourceSensor: 'S2',
        };
        globalLeadStore.addLead(ifrLead, tabId);
      }
    }
  }

  // 5. Analyze Links & Content for Cloud Buckets & Recon
  if (data.links !== undefined && data.links.length > 0) {
    for (const link of data.links) {
      if (typeof link.href !== 'string' || link.href.trim().length === 0) continue;
      const linkScope = resolveScopeStatus(link.href, settings);
      const reconLeads = detectReconLeads(
        link.href,
        link.href,
        linkScope,
        (targetUrl: string) => resolveScopeStatus(targetUrl, settings)
      );
      for (const lead of reconLeads) {
        globalLeadStore.addLead(lead, tabId);
        if (lead.ruleId === 'CLD-001' && lead.evidence.extractedNames !== undefined) {
          const KNOWN_PROVIDERS: CloudBucketProvider[] = [
            'aws',
            'gcp',
            'azure',
            'digitalocean',
            'cloudflare-r2',
            'alibaba-oss',
            'oracle-oss',
            'backblaze-b2',
          ];
          const matched = KNOWN_PROVIDERS.find(p => lead.tags.includes(p));
          const prov: CloudBucketProvider = matched !== undefined ? matched : 'generic';

          for (const bucketName of lead.evidence.extractedNames) {
            await recordBucket({
              bucket: bucketName,
              provider: prov,
              origin: lead.origin,
              scopeStatus: lead.scopeStatus,
            });
            if (!current()) throw new Error('Collection cancelled');
          }
        }
      }

      // Also evaluate parameter leads from discovered links
      if (link.href.includes('?')) {
        const linkParamLeads = detectParamLeads(link.href, linkScope);
        for (const pl of linkParamLeads) {
          globalLeadStore.addLead(pl, tabId);
        }
      }

      try {
        const u = new URL(link.href);
        if (typeof u.hostname === 'string' && u.hostname.length > 0 && u.hostname !== hostname) {
          await recordHost({
            hostname: u.hostname,
            scopeStatus: linkScope,
            discoveredVia: 'dom-link',
            firstSeen: Date.now(),
            lastSeen: Date.now(),
          });
        }
      } catch {
        // Ignore
      }
      if (!current()) throw new Error('Collection cancelled');
    }
  }

  // 6. Analyze Framework Hydration Globals
  const hyd = data.hydrationGlobals;
  if (hyd !== undefined) {
    const stateBlobs = [hyd.nextData, hyd.nuxt, hyd.initialState, hyd.apolloState, hyd.env].filter(
      (b): b is string => typeof b === 'string' && b.length > 0
    );
    for (const blob of stateBlobs) {
      const candidates = new Map<string, SecretCandidateEmit>();
      const secrets = detectSecrets(blob, url, scopeStatus, (c) => {
        candidates.set(c.leadId, c);
      });
      for (const s of secrets) {
        s.title = `[Hydration State] ${s.title}`;
      }
      ingestSecretLeads(secrets, candidates, tabId, settings, scopeStatus);
      const endpoints = detectEndpoints(blob, url, scopeStatus);
      for (const ep of endpoints) {
        globalLeadStore.addLead(ep, tabId);
      }
    }
  }

  // 7. Analyze HTML Comments
  if (data.comments !== undefined && data.comments.length > 0) {
    for (const comment of data.comments) {
      const candidates = new Map<string, SecretCandidateEmit>();
      const secretLeads = detectSecrets(comment, url, scopeStatus, (c) => {
        candidates.set(c.leadId, c);
      });
      for (const s of secretLeads) {
        s.title = `[HTML Comment] ${s.title}`;
      }
      ingestSecretLeads(secretLeads, candidates, tabId, settings, scopeStatus);
      const epLeads = detectEndpoints(comment, url, scopeStatus);
      for (const ep of epLeads) {
        ep.title = `[HTML Comment] ${ep.title}`;
        globalLeadStore.addLead(ep, tabId);
      }
    }
  }

  // 8. Storage Keys Analysis
  const allStorageKeys = [
    ...data.storageKeyNames.localStorage,
    ...data.storageKeyNames.sessionStorage,
  ];
  if (allStorageKeys.length > 0) {
    const authLeads = detectAuthLeads(
      {
        url,
        storageKeys: allStorageKeys,
      },
      scopeStatus
    );
    for (const l of authLeads) {
      globalLeadStore.addLead(l, tabId);
    }
    for (const k of allStorageKeys) {
      const cat = classifyParamName(k);
      await recordParam({
        name: k,
        category: cat,
        origin,
        contexts: ['storage-key'],
        scopeStatus,
      });
      if (!current()) throw new Error('Collection cancelled');
    }
  }

  // 9. Resource Timing Harvesting (host-only values from content script; accepts http/https URLs cleanly if passed by tests)
  if (data.resourceTiming !== undefined && data.resourceTiming.length > 0) {
    const normalizedPageHost = hostname.toLowerCase();
    for (const rawEntry of data.resourceTiming) {
      if (typeof rawEntry !== 'string') continue;
      const trimmed = rawEntry.trim();
      if (trimmed.length === 0 || trimmed.length > 2048) continue;
      try {
        let host = '';
        let scopeTarget = '';
        if (/^https?:\/\//i.test(trimmed)) {
          const u = new URL(trimmed);
          host = u.hostname.toLowerCase();
          scopeTarget = u.origin;
        } else if (!/[:/?#@\s]/.test(trimmed) || /^\[[0-9a-fA-F:]+\]$/.test(trimmed)) {
          const u = new URL(`https://${trimmed}`);
          host = u.hostname.toLowerCase();
          scopeTarget = host;
        }
        if (host.length > 0 && host !== normalizedPageHost) {
          await recordHost({
            hostname: host,
            scopeStatus: resolveScopeStatus(scopeTarget, settings),
            discoveredVia: 'resource-timing',
            firstSeen: Date.now(),
            lastSeen: Date.now(),
          });
        }
      } catch {
        // Ignore invalid resource timing entries
      }
      if (!current()) throw new Error('Collection cancelled');
    }
  }

  }

  // 10. V1 Passive Media & Document Inventory (F8 subtype: 'media-resource')
  if (mediaAllowed && data.mediaObservations !== undefined) {
    await globalMediaStore.ensureDismissalsLoaded();
    if (!current()) throw new Error('Collection cancelled');
    processMediaObservations(
      tabId ?? -1,
      origin,
      data.mediaObservations,
      settings,
      msg.documentGeneration ?? data.mediaObservations.documentGeneration ?? 1,
      msg.routeGeneration ?? data.mediaObservations.routeGeneration ?? 1,
      msg.isIncognito === true,
    );
  }

  return getLeadsState(tabId, origin, settings);
}

const MAX_RESPONSE_HINTS_PER_TAB = 500;
const MAX_LINK_CANDIDATES_PER_DOCUMENT = 64;
const RESPONSE_LINK_RESERVATION = 64;

interface StoredMediaResponseHint {
  hint: MediaResponseMetadataHint;
  topOrigin?: string | undefined;
  documentGeneration?: number | undefined;
}

const mediaResponseHints = new Map<number, Map<string, StoredMediaResponseHint | null>>();

export function recordMediaResponseHint(
  tabId: number,
  hint: MediaResponseMetadataHint,
  context?: { topOrigin?: string | undefined; documentGeneration?: number | undefined },
): void {
  if (!Number.isInteger(tabId) || tabId < 0 || !hint.url) return;
  let tabMap = mediaResponseHints.get(tabId);
  if (!tabMap) {
    tabMap = new Map();
    mediaResponseHints.set(tabId, tabMap);
  }
  const cleanUrl = sanitizeUrlForStorage(hint.url);
  const prior = tabMap.get(cleanUrl);
  // The storage-safe URL may collapse distinct raw references (e.g. masked query values).
  // Once a key collides, retain an ambiguity sentinel rather than letting arrival order choose.
  if (prior !== undefined) {
    tabMap.set(cleanUrl, null);
    return;
  }
  if (tabMap.size >= MAX_RESPONSE_HINTS_PER_TAB) {
    const oldest = tabMap.keys().next().value;
    if (oldest !== undefined) tabMap.delete(oldest);
  }
  const sanitizedLinks = Array.isArray(hint.linkTargets)
    ? Array.from(
        new Set(
          hint.linkTargets
            .map((t) => sanitizeLinkCandidateUrl(t, hint.url))
            .filter((t): t is string => t !== null),
        ),
      ).slice(0, 16)
    : undefined;
  const sanitizedHint: MediaResponseMetadataHint = {
    ...hint,
    url: cleanUrl || hint.url,
    ...(sanitizedLinks !== undefined && sanitizedLinks.length > 0 ? { linkTargets: sanitizedLinks } : { linkTargets: undefined }),
  };
  tabMap.set(cleanUrl, {
    hint: sanitizedHint,
    ...(context?.topOrigin !== undefined && context.topOrigin.length > 0 ? { topOrigin: context.topOrigin } : {}),
    ...(typeof context?.documentGeneration === 'number' && Number.isInteger(context.documentGeneration)
      ? { documentGeneration: context.documentGeneration }
      : {}),
  });
}

export function clearMediaResponseHintsForTab(tabId: number): void {
  mediaResponseHints.delete(tabId);
}

export function clearAllMediaResponseHints(): void {
  mediaResponseHints.clear();
}

export function scopeOrClearMediaResponseHintsForRoute(tabId: number, topOrigin: string): void {
  const tabMap = mediaResponseHints.get(tabId);
  if (!tabMap || !topOrigin) return;
  for (const [k, entry] of tabMap) {
    if (entry !== null && entry.topOrigin !== undefined && entry.topOrigin !== topOrigin) {
      tabMap.delete(k);
    }
  }
}

function resolveHintForUrl(
  tabId: number,
  rawUrl: string,
  topOrigin?: string,
  docGen?: number,
): MediaResponseMetadataHint | undefined {
  const tabMap = mediaResponseHints.get(tabId);
  if (!tabMap) return undefined;
  const cleanKey = sanitizeUrlForStorage(rawUrl);
  const entry = tabMap.get(cleanKey);
  if (!entry) return undefined;
  if (entry.topOrigin !== undefined && topOrigin !== undefined && entry.topOrigin !== topOrigin) {
    return undefined;
  }
  if (entry.documentGeneration !== undefined && docGen !== undefined && docGen < entry.documentGeneration) {
    return undefined;
  }
  return entry.hint;
}

/**
 * Reserves bounded capacity for HTTP response declarations (`RESPONSE_LINK_RESERVATION`) before
 * high-volume DOM/timing floods saturate `remainingTotal`.
 */
export function planReservedMediaAdmission<T>(
  domItems: readonly T[],
  linkItems: readonly T[],
  remainingTotal: number,
  policy: 'reserved' | 'round-robin' = 'reserved',
): T[] {
  if (policy === 'round-robin') {
    const out: T[] = [];
    const maxLen = Math.max(domItems.length, linkItems.length);
    for (let i = 0; i < maxLen; i++) {
      const d = domItems[i];
      if (d !== undefined) out.push(d);
      const l = linkItems[i];
      if (l !== undefined) out.push(l);
    }
    return out;
  }
  const reservedLinks = Math.min(linkItems.length, RESPONSE_LINK_RESERVATION, Math.max(0, remainingTotal));
  const domHeadroom = Math.max(0, remainingTotal - reservedLinks);
  const headDom = domItems.slice(0, domHeadroom);
  const tailDom = domItems.slice(domHeadroom);
  return [...headDom, ...linkItems, ...tailDom];
}

export function handleDetachMediaRelation(tabId: number | undefined, origin: string, identity: string): boolean {
  return globalMediaStore.detachMediaRelation(tabId, origin, identity);
}

export function processMediaObservations(
  tabId: number,
  topOrigin: string,
  payload: DomResourceCollectionPayload,
  settings: SettingsV2,
  docGenInput = 1,
  routeGenInput = 1,
  isIncognito = false,
): void {
  if (typeof payload !== 'object' || payload === null || !Array.isArray(payload.candidates)) return;

  const docGen = Number.isInteger(docGenInput) && docGenInput >= 1 ? docGenInput : 1;
  const routeGen = Number.isInteger(routeGenInput) && routeGenInput >= 1 ? routeGenInput : 1;
  const rawCandidateCount = typeof payload.rawCandidateCount === 'number' && Number.isFinite(payload.rawCandidateCount)
    ? Math.max(0, Math.min(100_000, Math.floor(payload.rawCandidateCount)))
    : payload.candidates.length;
  const collectorDropped = typeof payload.droppedAtCollector === 'number' && Number.isFinite(payload.droppedAtCollector)
    ? Math.max(0, Math.min(100_000, Math.floor(payload.droppedAtCollector)))
    : 0;

  const budget = globalMediaStore.peekDocumentWorkBudget({
    tabId,
    origin: topOrigin,
    documentGeneration: docGen,
    routeGeneration: routeGen,
    isIncognito,
  });
  if (budget.rejectedStale) return;

  const guessPreScreenBucket = (raw: RawDomResourceCandidate): MediaQuotaBucket => {
    const mime = (raw.declaredMime ?? '').toLowerCase();
    const srcName = raw.sourceName.toLowerCase();
    if (
      srcName === 'img.src' || srcName === 'picture.source.srcset' || srcName === 'srcset' || srcName === 'svg:image' ||
      mime.startsWith('image/') ||
      (/\.(?:png|jpe?g|gif|webp|avif|svg|ico|bmp)(?:$|[?#])/i.test(raw.rawUrl) && mime.length === 0)
    ) {
      return 'images';
    }
    if (
      mime === 'application/pdf' || mime.includes('wordprocessingml') || mime.includes('spreadsheetml') ||
      mime.includes('presentationml') || mime === 'text/csv' || mime === 'application/csv' ||
      /\.(?:pdf|docx?|docm|dotx?|dotm|xlsx?|xlsm|xlsb|xltx?|pptx?|pptm|ppsx?|potx?|odt|ott|ods|ots|odp|otp|rtf|csv)(?:$|[?#])/i.test(raw.rawUrl)
    ) {
      return 'documents';
    }
    if (
      mime.includes('mpegurl') || mime === 'application/dash+xml' || mime === 'text/vtt' ||
      /\.(?:m3u8|mpd|vtt|srt|ttml|dfxp)(?:$|[?#])/i.test(raw.rawUrl)
    ) {
      return 'manifestsAndSidecars';
    }
    if (
      mime.startsWith('audio/') || mime.startsWith('video/') ||
      /\.(?:mp4|webm|mov|m4v|mkv|avi|mp3|wav|ogg|m4a|aac|flac|opus)(?:$|[?#])/i.test(raw.rawUrl)
    ) {
      return 'audioVideo';
    }
    return 'unknownOther';
  };

  const now = Date.now();
  const correlationEntries: MediaCorrelationEntry[] = [];
  const ingestEntries: Array<{
    lead: Lead;
    variantHash: string;
    groupId?: string | undefined;
    relationHint?: RawDomResourceCandidate['relationHint'];
    etagDigest?: string | undefined;
  }> = [];

  const domItems: Array<{ raw: RawDomResourceCandidate; declaringResponseUrl?: string | undefined }> = payload.candidates
    .map((raw) => ({ raw }));

  // Promote bounded, sanitized response Link targets from trusted same-origin/generation responses.
  const tabHints = mediaResponseHints.get(tabId);
  let linkCandidateCount = 0;
  const linkItems: Array<{ raw: RawDomResourceCandidate; declaringResponseUrl?: string | undefined }> = [];
  if (tabHints && tabHints.size > 0) {
    const seenLinkTargets = new Set<string>();
    for (const storedEntry of tabHints.values()) {
      if (storedEntry === null) continue;
      if (storedEntry.topOrigin !== undefined && storedEntry.topOrigin !== topOrigin) continue;
      if (storedEntry.documentGeneration !== undefined && docGen < storedEntry.documentGeneration) continue;
      const storedHint = storedEntry.hint;
      if (!Array.isArray(storedHint.linkTargets) || storedHint.linkTargets.length === 0) continue;
      const maskedSource = maskLocation(storedHint.url);
      const declaringSource = maskedSource.length > 0 ? maskedSource : sanitizeUrlForStorage(storedHint.url);
      for (const rawTarget of storedHint.linkTargets) {
        if (linkCandidateCount >= MAX_LINK_CANDIDATES_PER_DOCUMENT) break;
        const cleanTarget = sanitizeLinkCandidateUrl(rawTarget, storedHint.url);
        if (cleanTarget === null || seenLinkTargets.has(cleanTarget)) continue;
        seenLinkTargets.add(cleanTarget);
        linkCandidateCount += 1;
        linkItems.push({
          raw: {
            rawUrl: cleanTarget,
            observedVia: 'webrequest-response',
            observationKind: 'declared-reference',
            sourceName: 'http.link',
          },
          declaringResponseUrl: declaringSource,
        });
      }
      if (linkCandidateCount >= MAX_LINK_CANDIDATES_PER_DOCUMENT) break;
    }
  }

  const candidateQueue = planReservedMediaAdmission(domItems, linkItems, budget.remainingTotal, 'reserved');

  let usedTotalBudget = 0;
  let usedImageBudget = 0;
  let workerRejected = 0;
  const preDroppedByClass: Record<'documents' | 'manifestsAndSidecars' | 'audioVideo' | 'images' | 'unknownOther', number> = {
    documents: 0,
    manifestsAndSidecars: 0,
    audioVideo: 0,
    images: 0,
    unknownOther: 0,
  };

  for (const { raw, declaringResponseUrl } of candidateQueue) {
    if (
      typeof raw !== 'object' ||
      raw === null ||
      typeof raw.rawUrl !== 'string' ||
      raw.rawUrl.length === 0 ||
      raw.rawUrl.length > MEDIA_LIMITS.maxUrlCodeUnits ||
      !VALID_MEDIA_OBSERVED_VIA.has(raw.observedVia) ||
      !VALID_MEDIA_OBSERVATION_KINDS.has(raw.observationKind)
    ) {
      workerRejected += 1;
      continue;
    }

    // Enforce cumulative document-generation raw-work ceiling + fair image headroom BEFORE classification/correlation
    const preBucket = guessPreScreenBucket(raw);
    const likelyImg = preBucket === 'images';
    if (usedTotalBudget >= budget.remainingTotal) {
      preDroppedByClass[preBucket] += 1;
      continue;
    }
    if (likelyImg && usedImageBudget >= budget.remainingImages) {
      preDroppedByClass.images += 1;
      continue;
    }
    usedTotalBudget += 1;
    if (likelyImg) usedImageBudget += 1;

    const hint = raw.isOpaqueBlob === true ? undefined : resolveHintForUrl(tabId, raw.rawUrl, topOrigin, docGen);
    const classified = classifyMediaCandidate(raw, hint);
    if (!classified) {
      workerRejected += 1;
      continue;
    }

    const assetScope: Lead['scopeStatus'] = classified.sanitized.isOpaqueBlob
      ? resolveScopeStatus(topOrigin, settings)
      : resolveScopeStatus(classified.sanitized.origin, settings);

    const obs = buildObservationSummary(classified, raw, assetScope, docGen, routeGen, now, hint);
    if (declaringResponseUrl !== undefined && obs.relationType === undefined) {
      obs.relationType = 'same-page-context';
      obs.relationStrength = 'weak';
      obs.relatedSanitizedUrl = declaringResponseUrl;
      if (!obs.evidenceStates.includes('relationship-inferred')) {
        obs.evidenceStates.push('relationship-inferred');
      }
    }

    const ruleEval = evaluateMediaRules(classified);
    const ruleId = ruleEval.primaryRuleId;
    const potential = ruleEval.potential;

    const isCsvExport =
      !classified.classificationConflict &&
      ruleEval.matchedRules.some((m) => m.ruleId === 'MEDIA-DATA-001');
    const classLabel = classified.resourceClass.toUpperCase();
    const title = classified.classificationConflict
      ? `Media/Document Reference With Suffix-MIME Mismatch (${classified.sanitized.decodedBasename || classLabel})`
      : isCsvExport
        ? `CSV Data Export Reference Observed${classified.sanitized.decodedBasename ? `: ${classified.sanitized.decodedBasename}` : ''}`
        : `${classLabel} Resource Reference Observed${classified.sanitized.decodedBasename ? `: ${classified.sanitized.decodedBasename}` : ''}`;

    const tags = ['media-resource', `class:${classified.resourceClass}`, `via:${raw.observedVia}`];
    if (classified.sanitized.signedUrlFamily !== 'none') tags.push(`signed:${classified.sanitized.signedUrlFamily}`);
    if (assetScope === 'out-of-scope') tags.push('media-third-party-out-of-scope');
    if (classified.classificationConflict) tags.push('mime-suffix-conflict');
    if (declaringResponseUrl !== undefined) tags.push('response-link-declaration');

    const maskedMediaLoc = maskLocation(obs.sanitizedUrl);
    const mediaObsWithSpec = {
      ...obs,
      mediaSpecVersion: MEDIA_SPEC_VERSION,
    };
    const matchedRuleList = ruleEval.matchedRules.map((m) => `${m.ruleId} (${m.category})`).join(', ');
    const excerptLines = [
      `Resource class: ${classified.resourceClass} (${classified.classificationSource})`,
      `Sanitized URL: ${obs.sanitizedUrl}`,
      `Matched rules: ${matchedRuleList}`,
      `Observed via: ${raw.observedVia} (${raw.sourceName}) | Kind: ${obs.observationKind}`,
      `MIME: ${obs.mimeType ?? 'unknown'}${typeof obs.suffixClass === 'string' && obs.suffixClass.length > 0 ? ` | Suffix: .${obs.suffixClass}` : ''}${obs.classificationConflict === true ? ' (MIME/suffix mismatch)' : ''}`,
      `Query/Token Clues: ${obs.signedUrlFamily}${obs.sensitiveQueryKeyPresent ? ' (query values redacted)' : ''}`,
      ...(declaringResponseUrl !== undefined
        ? [`Weak declaration: HTTP Link header on ${declaringResponseUrl} (target not fetched)`]
        : []),
      `States: ${obs.evidenceStates.join(', ')}`,
    ];
    const mediaExcerpt = excerptLines.join('\n');

    const lead: Lead = {
      id: nextId('MEDIA'),
      explain: getExplanationForRule(ruleId),
      ruleId,
      family: 'F8',
      subtype: 'media-resource',
      resourceClass: classified.resourceClass,
      tier: 'observed',
      potential,
      confidence: classified.classificationConflict
        ? 0.55
        : (classified.resourceClass === 'archive' || classified.resourceClass === 'config'
            ? 0.65
            : (classified.classificationSource === 'mime' ? 0.9 : 0.8)),
      title,
      needs: ['confirm whether intended audience and access policy restrict this referenced resource'],
      doesNotProve: [
        'confidentiality or restricted business intent',
        'unauthorized exposure or server access failure',
        ...(declaringResponseUrl !== undefined ? ['active fetch or server-side reachability of Link target'] : []),
      ],
      evidence: {
        preview: maskSecret(obs.sanitizedUrl),
        location: maskedMediaLoc.length > 0 ? maskedMediaLoc : maskSecret(obs.sanitizedUrl),
        context: `Observed via ${raw.observedVia} (${raw.sourceName})${obs.mimeType !== undefined && obs.mimeType.length > 0 ? `; MIME: ${obs.mimeType}` : '; MIME: unknown'}${obs.sensitiveQueryKeyPresent ? `; redacted tokenized query (${obs.signedUrlFamily})` : ''}${declaringResponseUrl !== undefined ? `; weak Link declaration from ${declaringResponseUrl} (target not fetched)` : ''}`,
        sanitizedExcerpt: mediaExcerpt,
      },
      tags,
      scopeStatus: assetScope,
      timestamp: now,
      origin: topOrigin,
      url: obs.sanitizedUrl,
      sourceSensor: raw.observationKind === 'response-metadata' || raw.observedVia === 'webrequest-response' ? 'S1' : 'S2',
      remediation: 'Confirm intended visibility and server-side authorization; never treat presence of a reference or CDN URL alone as a confirmed exposure.',
      mediaObservation: mediaObsWithSpec,
    };

    correlationEntries.push({
      lead,
      obs: mediaObsWithSpec,
      groupId: raw.groupId,
      relationHint: raw.relationHint,
      etagDigest: hint?.etagDigest,
    });
    ingestEntries.push({
      lead,
      variantHash: classified.sanitized.variantHash,
      groupId: raw.groupId,
      relationHint: raw.relationHint,
      etagDigest: hint?.etagDigest,
    });
  }

  correlateMediaObservations(correlationEntries);
  const verifiedMedia = applyPassiveVerdicts(ingestEntries.map((e) => e.lead));
  const verifiedPayload = ingestEntries.map((e, i) => ({
    lead: verifiedMedia[i] ?? e.lead,
    variantHash: e.variantHash,
    groupId: e.groupId,
    relationHint: e.relationHint,
    etagDigest: e.etagDigest,
  }));

  globalMediaStore.ingestDocumentBatch({
    tabId,
    origin: topOrigin,
    documentGeneration: docGen,
    routeGeneration: routeGen,
    rawCandidateCount: Math.max(rawCandidateCount, payload.candidates.length) + linkCandidateCount,
    collectorDropped,
    collectorDropsBySource: payload.collectorDropsBySource,
    sourceLedger: payload.sourceLedger,
    workerRejected,
    imageDrops: payload.imageDrops,
    timingBufferFull: payload.timingBufferFull,
    isIncognito,
    preDroppedByClass,
    entries: verifiedPayload,
  });
}

const tabMainWorldCounts = new Map<number, number>();
const MAX_BACKGROUND_S3_PER_TAB = 100;

export function resetMainWorldCountForTab(tabId: number): void {
  tabMainWorldCounts.delete(tabId);
}

/**
 * S3: Sensor 3 Main-World Hook event handler.
 */
export function handleMainWorldEvent(
  msg: MainWorldLeadsEventMessage,
  settings: SettingsV2
): LeadStateUpdateMessage {
  const { url, origin, event, tabId } = msg;

  // Authoritative monitoring & capture policy gate: Fail closed if Off, not permitted, or stale
  if (!canCollectForTab(tabId ?? -1, url, { settings, generation: msg.generation })) {
    return {
      type: 'LEAD_STATE_UPDATE',
      tabId: tabId ?? -1,
      origin,
      leads: [],
      activeChains: [],
      stats: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    };
  }

  if (typeof event !== 'object' || event === null || typeof event.eventType !== 'string') {
    return getLeadsState(tabId, origin);
  }

  // Schema validation on background boundary: reject unknown event types
  if (!['sink', 'postmessage_call', 'postmessage_listener', 'storage_write'].includes(event.eventType)) {
    return getLeadsState(tabId, origin);
  }

  // Enforce background rate limit per tab
  if (typeof tabId === 'number' && tabId >= 0) {
    const curCount = tabMainWorldCounts.get(tabId) ?? 0;
    if (curCount >= MAX_BACKGROUND_S3_PER_TAB) {
      return getLeadsState(tabId, origin);
    }
    tabMainWorldCounts.set(tabId, curCount + 1);
  }

  const safeUrl = typeof url === 'string' ? url : '';
  const maskedLoc = maskLocation(safeUrl);
  const sanitizedUrl = maskedLoc.length > 0 ? maskedLoc : safeUrl;
  const scopeStatus = resolveScopeStatus(sanitizedUrl, settings);

  if (scopeStatus === 'out-of-scope') {
    return getLeadsState(tabId, origin);
  }

  if (event.eventType === 'sink') {
    if (typeof event.sinkName !== 'string' || event.sinkName.length === 0 || !S3_ALLOWED_SINKS.has(event.sinkName)) {
      return getLeadsState(tabId, origin);
    }
    if (typeof event.sourceCategory === 'string' && event.sourceCategory.length > 0 && !S3_ALLOWED_SOURCE_CATEGORIES.has(event.sourceCategory)) {
      return getLeadsState(tabId, origin);
    }
    const sourceCategory = typeof event.sourceCategory === 'string' && event.sourceCategory.length > 0
      ? event.sourceCategory
      : 'controlled input';
    const sinkName = event.sinkName;
    const contextStr = `Sink ${sinkName} invoked with ${sourceCategory}`;
    const lead: Lead = {
      id: nextId('SINK-TAINT'),
      ruleId: 'PAR-004',
      family: 'F5',
      tier: 'weak',
      potential: 'medium',
      confidence: 0.7,
      title: `[Page-Reported] Client-Side DOM Sink Execution with Controlled Input (${sinkName})`,
      needs: ['audit whether input reaches sink unescaped to verify DOM XSS'],
      doesNotProve: ['exploitable DOM XSS execution'],
      evidence: {
        preview: maskSecret(`Controlled input from ${sourceCategory} detected`),
        location: maskLocation(sanitizedUrl),
        context: contextStr,
      },
      tags: ['page-reported', 'dom-xss', 'sink', 'taint-lite', sinkName],
      scopeStatus,
      timestamp: Date.now(),
      origin,
      url: sanitizedUrl,
      sourceSensor: 'S3',
    };
    globalLeadStore.addLead(lead, tabId);
  } else if (event.eventType === 'postmessage_call') {
    const detailsStr = 'window.postMessage sent message to wildcard target origin "*"';
    const lead: Lead = {
      id: nextId('POST-WILD'),
      ruleId: 'IFR-001',
      family: 'F8',
      tier: 'weak',
      potential: 'low',
      confidence: 0.65,
      title: `[Page-Reported] window.postMessage Dispatched to Wildcard Target Origin "*"`,
      needs: ['inspect message payload and determine if sensitive tokens or state can be intercepted'],
      doesNotProve: ['unauthorized cross-origin token interception'],
      evidence: {
        preview: maskSecret(detailsStr),
        location: maskLocation(sanitizedUrl),
        context: detailsStr,
      },
      tags: ['page-reported', 'postmessage', 'wildcard-origin', 'cross-origin'],
      scopeStatus,
      timestamp: Date.now(),
      origin,
      url: sanitizedUrl,
      sourceSensor: 'S3',
    };
    globalLeadStore.addLead(lead, tabId);
  } else if (event.eventType === 'postmessage_listener') {
    const detailsStr = 'Message listener registered without origin validation check';
    const lead: Lead = {
      id: nextId('POST-NO-ORIGIN'),
      ruleId: 'IFR-002',
      family: 'F8',
      tier: 'whisper',
      potential: 'info',
      confidence: 0.6,
      title: `[Page-Reported] window message Event Listener Registered Without Origin Validation Check`,
      needs: ['verify if listener handler processes untrusted cross-origin postMessage payloads'],
      doesNotProve: ['cross-origin message manipulation'],
      evidence: {
        preview: maskSecret(detailsStr),
        location: maskLocation(sanitizedUrl),
        context: detailsStr,
      },
      tags: ['page-reported', 'postmessage', 'missing-origin-check', 'event-listener'],
      scopeStatus,
      timestamp: Date.now(),
      origin,
      url: sanitizedUrl,
      sourceSensor: 'S3',
    };
    globalLeadStore.addLead(lead, tabId);
  } else if (event.eventType === 'storage_write') {
    const rawKey = typeof event.storageKey === 'string'
      ? event.storageKey.slice(0, 64).replace(/[^\w.:-]/g, '')
      : '';
    if (rawKey.length === 0) {
      return getLeadsState(tabId, origin);
    }
    const safeKey = maskSecret(rawKey);
    const allowedShapes = ['JWT (JSON Web Token)', 'Bearer Token', 'High-Entropy Hex Token'];
    const tokenShape = typeof event.tokenShape === 'string' && allowedShapes.includes(event.tokenShape)
      ? event.tokenShape
      : undefined;
    const contextStr = tokenShape !== undefined
      ? `Storage write to key "${safeKey}" contains ${tokenShape} shape in memory`
      : `Storage write to key "${safeKey}" observed`;
    const lead: Lead = {
      id: nextId('STOR-TOKEN'),
      ruleId: 'AUTH-003',
      family: 'F4',
      tier: 'whisper',
      potential: 'info',
      confidence: 0.65,
      title: `[Page-Reported] Client-Side Storage Token Write Observed (${safeKey})`,
      needs: ['check if tokens stored in localStorage are vulnerable to XSS exfiltration'],
      doesNotProve: ['token compromise'],
      evidence: {
        preview: safeKey,
        location: maskLocation(sanitizedUrl),
        context: contextStr,
      },
      tags: ['page-reported', 'storage', 'token', 'auth-lead'],
      scopeStatus,
      timestamp: Date.now(),
      origin,
      url: sanitizedUrl,
      sourceSensor: 'S3',
    };
    globalLeadStore.addLead(lead, tabId);
  }

  return getLeadsState(tabId, origin);
}

/**
 * S4: Sensor 4 DevTools collected leads handler.
 */
export function handleDevToolsLeads(
  leads: Lead[],
  tabId?: number
): LeadStateUpdateMessage {
  let origin = 'https://unknown';
  for (const lead of leads) {
    lead.sourceSensor = 'S4';
    globalLeadStore.addLead(lead, tabId);
    if (typeof lead.origin === 'string' && lead.origin.length > 0 && lead.origin !== 'https://unknown') {
      origin = lead.origin;
    }
  }

  return getLeadsState(tabId, origin);
}

/**
 * Handles triage and pin updates on leads.
 */
export function handleLeadAction(
  leadId: string,
  action: 'pin' | 'unpin' | 'triage',
  triageState?: Lead['triageState'],
  pinned?: boolean,
  reason?: Lead['triageReason'],
  expectedContext?: { tabId?: number; generation?: number; origin?: string },
): boolean {
  try {
    const newPinned = action === 'pin' ? true : action === 'unpin' ? false : pinned;
    return globalLeadStore.updateLeadTriage(leadId, triageState, newPinned, reason, expectedContext);
  } catch {
    return false;
  }
}

/**
 * Returns current lead state for tab or origin, with evaluated chains and ranked order.
 */
export function getLeadsState(
  tabId?: number,
  origin?: string,
  settings?: SettingsV2,
): LeadStateUpdateMessage {
  let leads: Lead[] = [];

  if (tabId !== undefined && tabId >= 0) {
    leads = globalLeadStore.getLeadsForTab(tabId, typeof origin === 'string' && origin.length > 0 ? origin : '');
  } else if (typeof origin === 'string' && origin.length > 0) {
    leads = globalLeadStore.getLeadsForOrigin(origin);
  } else {
    leads = globalLeadStore.getAllLeads();
  }

  // Correlate Chains
  const chainResult = evaluateChains(leads);
  // Self-check: every lead gets an explicit verdict across evidence, scope, and security assessment
  const verified = applyPassiveVerdicts(chainResult.leads);
  const ranked = rankLeads(verified);
  const mlShadowActive = settings?.mlShadowEnabled === true;
  const leadsWithShadow = applyShadowMlToLeads(ranked, mlShadowActive);

  const effectiveOrigin = typeof origin === 'string' && origin.length > 0 ? origin : 'https://unknown';
  const mediaEnabled = settings ? settings.mediaDetectionEnabled !== false : true;
  const isIncogTab = tabId !== undefined && incognitoTabIds.has(tabId);
  const mediaInv = globalMediaStore.getTabInventory(tabId, effectiveOrigin, mediaEnabled, isIncogTab);
  const verifiedMedia = applyShadowMlToLeads(
    rankLeads(applyPassiveVerdicts(mediaInv.mediaLeads)),
    mlShadowActive,
  );

  // Compute summary stats
  const stats = {
    total: leadsWithShadow.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  for (const lead of leadsWithShadow) {
    if (lead.potential === 'critical') stats.critical++;
    else if (lead.potential === 'high') stats.high++;
    else if (lead.potential === 'medium') stats.medium++;
    else if (lead.potential === 'low') stats.low++;
    else if (lead.potential === 'info') stats.info++;
  }

  return {
    type: 'LEAD_STATE_UPDATE',
    tabId,
    origin: effectiveOrigin,
    retention: globalLeadStore.retention(effectiveOrigin),
    leads: leadsWithShadow,
    mediaLeads: verifiedMedia,
    mediaCoverage: mediaInv.mediaCoverage,
    mediaDismissals: mediaInv.mediaDismissals,
    activeChains: chainResult.activeChains,
    stats,
  };
}

/**
 * Active Hunter probe execution handler.
 */
export async function handleHunterProbe(
  probe: HunterProbeRequest,
  scopeStatus: Lead['scopeStatus'] = 'unknown',
  config: HunterConfig = { enabled: false, maxRequestsPerSecond: 1 },
  confirmedByUser = false,
  operatingMode: SettingsV2['operatingMode'] = 'normal',
): Promise<HunterLedgerEntry> {
  if (operatingMode !== 'hunter' || config.enabled !== true) {
    return executeHunterProbe(probe, scopeStatus, { ...config, enabled: false }, confirmedByUser);
  }
  if (!(await hasHunterTargetPermission(probe.targetUrl))) {
    return {
      id: `ledger-no-perm-${Date.now()}`,
      timestamp: Date.now(),
      request: probe,
      confirmedByUser,
      scopeStatus,
      resultNotes: 'Blocked: Browser host permission is not granted for this target origin.',
    };
  }
  return executeHunterProbe(probe, scopeStatus, config, confirmedByUser);
}

/**
 * Active self-check of a single lead. Runs ONLY when operatingMode is 'hunter',
 * the researcher asked for it (confirmedByUser), browser host permission is granted,
 * and every Hunter gate passes per target URL (in-scope, Hunter enabled, read-only method, rate-limited, no cookies).
 * The resulting verdict is stored on the lead; response bodies are inspected in memory and discarded.
 */
export async function handleVerifyLead(
  leadId: string,
  settings: SettingsV2,
  confirmedByUser = false,
  approvedPlan?: ApprovedProbePlan,
): Promise<LeadVerdict | undefined> {
  if (approvedPlan === undefined) return undefined;
  const lead = globalLeadStore.getLead(leadId);
  if (lead === undefined) return undefined;

  const baseConfig: HunterConfig = settings.hunterConfig ?? { enabled: false, maxRequestsPerSecond: 1 };
  const modeActive = isHunterModeActive(settings);
  const verdict = await verifyLeadActive(lead, {
    resolveScope: (url: string) => resolveScopeStatus(url, settings),
    probe: async (req, scope, bodyLimit) => {
      const permitted = modeActive && (await hasHunterTargetPermission(req.targetUrl));
      const effectiveConfig = permitted ? baseConfig : { ...baseConfig, enabled: false };
      return executeHunterProbeWithBody(req, scope, effectiveConfig, confirmedByUser, bodyLimit);
    },
    corsProbe: async (url, scope) => {
      const permitted = modeActive && (await hasHunterTargetPermission(url));
      const effectiveConfig = permitted ? baseConfig : { ...baseConfig, enabled: false };
      return executeHunterCorsProbe(url, scope, effectiveConfig, confirmedByUser);
    },
    approvedPlan,
  });
  globalLeadStore.setVerdict(leadId, verdict);
  return verdict;
}
