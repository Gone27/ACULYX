import { sessionMessages, type SessionIssue } from '../../shared/local-status';
import type { SessionHistorySummary } from '../../shared/messaging';
import { isFalsePositiveReason } from '../../shared/reporting/disposition';
import { readExplanation } from '../explanation';
import {
  normalizeLeadFamily,
  type Lead,
  type LeadFamily,
  type EvidenceTier,
  type LeadPotential,
  type LeadSensor,
  type CredentialCheckResult,
  type CredentialCheckStatus,
  type CredentialProvider,
  type LeadVerdict,
} from '../types';
import {
  maskSecret,
  maskLocation,
  sha256Hex,
  sanitizeEvidenceExcerpt,
  isExcerptDisallowedLead,
  MAX_EVIDENCE_EXCERPT_CHARS,
} from '../sieve/mask';
import { redactAllSecrets } from '../../shared/reporting/report-builder';
import { calculateLeadPriority } from '../ranking/ranking';
import { sanitizeFacts, sanitizeVerdict } from '../verify/sanitize';
import { sanitizeMediaObservation } from './media-store';

const VALID_CRED_STATUSES = new Set<CredentialCheckStatus>([
  'not_checked', 'active_at_check', 'inactive_at_check',
  'permission_limited', 'unknown', 'unsupported',
]);
const VALID_CRED_PROVIDERS = new Set<CredentialProvider>(['github', 'stripe', 'slack']);

// Storage and reports accept only exact, provider-specific labels. This list
// is deliberately independent of any network capability or verification logic.
const publicFamilies: Record<CredentialProvider, ReadonlySet<string>> = {
  github: new Set(['ghp', 'gho', 'ghu', 'github_pat']),
  stripe: new Set(['sk_live', 'sk_test', 'rk_live', 'rk_test']),
  slack: new Set(['xoxb', 'xoxp']),
};

export function sanitizeCredentialCheck(raw: unknown): CredentialCheckResult | undefined {
  if (raw === undefined || raw === null || typeof raw !== 'object') return undefined;
  const r = raw as Record<string, unknown>;
  const status = typeof r.status === 'string' && VALID_CRED_STATUSES.has(r.status as CredentialCheckStatus)
    ? (r.status as CredentialCheckStatus)
    : 'unknown';
  const provider = typeof r.provider === 'string' && VALID_CRED_PROVIDERS.has(r.provider as CredentialProvider)
    ? (r.provider as CredentialProvider)
    : undefined;
  if (!provider) return undefined;
  const tokenFamily = typeof r.tokenFamily === 'string' && publicFamilies[provider].has(r.tokenFamily)
    ? r.tokenFamily : 'unknown';
  const checkedAt = typeof r.checkedAt === 'number' && Number.isFinite(new Date(r.checkedAt).getTime()) ? r.checkedAt : 0;
  const rawDetails = typeof r.details === 'string' ? r.details.slice(0, 500) : '';
  const cleanDetails = redactAllSecrets(rawDetails.replace(/[\x00-\x1F\x7F]/g, ''));
  const livemode = typeof r.livemode === 'boolean' ? r.livemode : undefined;
  // Allowlist: never persist rawToken, login, workspace, account IDs, response text
  return {
    status,
    provider,
    tokenFamily,
    checkedAt,
    // An unsupported-family message can echo the invalid field in its text.
    details: tokenFamily === 'unknown' ? 'Credential family unavailable.' : cleanDetails,
    ...(livemode !== undefined ? { livemode } : {}),
  };
}

const VALID_TIERS = new Set<EvidenceTier>(['observed', 'strong', 'weak', 'whisper']);
const VALID_POTENTIALS = new Set<LeadPotential>(['critical', 'high', 'medium', 'low', 'info']);
const VALID_SENSORS = new Set<LeadSensor>(['S1', 'S2', 'S3', 'S4', 'S5']);
const VALID_SCOPES = new Set<Lead['scopeStatus']>(['in-scope', 'out-of-scope', 'unknown']);
const VALID_TRIAGE_STATES = new Set<NonNullable<Lead['triageState']>>(['open', 'triaged', 'false_positive', 'resolved']);

const MAX_LEADS_PER_ORIGIN = 200;
const SESSION_STORAGE_KEY = 'aculyx_session_leads_v3';
const LEGACY_KEY = 'aculyx_session_leads_v2';

interface Membership {
  tabId: number;
  generation: number;
}

const MAX_OBSERVATIONS = 65535;

interface ObservationStats {
  firstSeen: number;
  count: number;
}

interface StoredRow {
  stats?: ObservationStats;
  identityAmbiguous?: boolean;
  source: string;
  lead: Lead;
  membership?: Membership;
}

function validOrigin(origin: unknown): origin is string {
  if (typeof origin !== 'string') return false;
  try {
    const url = new URL(origin);
    return (url.protocol === 'https:' || url.protocol === 'http:') && url.origin === origin;
  } catch { return false; }
}

export class LeadStore {
  private readonly originLeads = new Map<string, Lead[]>();
  private readonly leadById = new Map<string, Lead>();
  private readonly dedupMap = new Map<string, string>();
  private readonly keys = new Map<string, string>();
  private readonly observationStats = new Map<string, ObservationStats>();
  // Masked identity evidence cannot safely join another observation.
  private readonly ambiguousIdentity = new Set<string>();
  // One short-lived confirmation per site. Never restore a deletion approval after a restart.
  private readonly historyApprovals = new Map<string, { token: string; expires: number; ids: string[] }>();
  private readonly membership = new Map<string, Membership>();
  private readonly tabToLeads = new Map<number, Set<string>>();
  private readonly evictions = new Map<string, { total: number; pinned: number }>();
  private tabGenerationResolver?: (tabId: number) => number;
  private sourceResolver?: (tabId: number, generation: number) => string | undefined;
  private saveTimeout: ReturnType<typeof setTimeout> | null = null;
  private readonly ready: Promise<void>;
  private writes = Promise.resolve();
  private writeFailures = 0;
  private readonly detachedDuringLoad = new Set<number>();
  private readonly clearedDuringLoad = new Set<string>();
  private resetDuringLoad = false;
  private loading = true;
  private revision = 0;
  private issue: SessionIssue | null = null;
  private unreadSession = false;
  public onLeadRemoved?: (leadId: string) => void;
  public onCleared?: () => void;

  public setTabGenerationResolver(resolver: (tabId: number) => number): void {
    this.tabGenerationResolver = resolver;
  }

  public setSourceResolver(resolver: (tabId: number, generation: number) => string | undefined): void {
    this.sourceResolver = resolver;
  }

  constructor() {
    this.ready = this.loadFromSession().finally(() => {
      this.loading = false;
      this.detachedDuringLoad.clear();
      this.clearedDuringLoad.clear();
    });
  }

  public init(): Promise<void> {
    return this.ready;
  }

  public retention(origin: string): { total: number; pinned: number; notice: string; issue?: SessionIssue } {
    const issue = this.issue;
    return { total: 0, pinned: 0, ...this.evictions.get(origin),
      ...(issue ? { issue, notice: sessionMessages[issue] } : { notice: '' }) };
  }

  private async removeCache(keys: string[]): Promise<void> {
    try {
      await chrome.storage.session.remove(keys);
    } catch {
      this.writeFailures++;
      this.issue = 'session_cleanup';
    }
  }

  private hasStorageSession(): boolean {
    return typeof chrome !== 'undefined' && Boolean(chrome?.storage?.session);
  }

  private async loadFromSession(): Promise<void> {
    if (!this.hasStorageSession()) {
      this.issue = 'session_unavailable';
      return;
    }
    let res: Record<string, unknown>;
    try {
      res = await chrome.storage.session.get([SESSION_STORAGE_KEY, LEGACY_KEY]);
    } catch {
      // A temporary read failure says nothing about the validity of the saved records.
      if (!this.resetDuringLoad) {
        this.issue = 'session_read';
        this.unreadSession = true;
      }
      return;
    }
    try {
      if (this.resetDuringLoad) return;
      if (res[LEGACY_KEY] !== undefined) {
        // The old global index cannot establish document ownership, even for a single remaining link.
        this.issue = 'session_legacy';
        this.queueWrite(() => this.removeCache([LEGACY_KEY]));
      }
      const data = res[SESSION_STORAGE_KEY] as { version?: unknown; rows?: StoredRow[]; evictions?: unknown } | undefined;
      if (data === undefined) return;
      if (data?.version !== 3 || !Array.isArray(data.rows)) {
        this.issue = 'session_schema';
        this.queueWrite(() => this.removeCache([SESSION_STORAGE_KEY]));
        return;
      }
      // Never choose a winner for a duplicate identity, including collisions after masking.
      const candidates = new Map<string, StoredRow>();
      let repairedCredential = false;
      const ids = new Set<string>();
      for (const row of data.rows) {
        try {
          if (typeof row.lead.id !== 'string') continue;
          const id = redactAllSecrets(row.lead.id.slice(0, 100));
          if (!id) continue;
          if (ids.has(id)) {
            candidates.delete(id);
            continue;
          }
          ids.add(id);
          const lead = this.sanitizeLeadEvidence(row.lead);
          if (!lead || lead.id !== id) continue;
          if (row.lead.credentialCheck !== undefined &&
              JSON.stringify(row.lead.credentialCheck) !== JSON.stringify(lead.credentialCheck)) repairedCredential = true;
          const member = row.membership;
          if (!validOrigin(row.source) || !validOrigin(lead.origin) ||
              lead.scopeStatus === 'out-of-scope' || (member !== undefined &&
              (!Number.isSafeInteger(member.tabId) || member.tabId < 0 ||
               !Number.isSafeInteger(member.generation) || member.generation < 0))) continue;
          const stats = row.stats;
          const firstSeen = stats && Number.isFinite(stats.firstSeen) && stats.firstSeen >= 0 &&
            stats.firstSeen <= lead.timestamp ? stats.firstSeen : lead.timestamp;
          const count = stats && Number.isSafeInteger(stats.count) && stats.count > 0 ?
            Math.min(MAX_OBSERVATIONS, stats.count) : 1;
          candidates.set(lead.id, { source: row.source, lead, stats: { firstSeen, count },
            ...(row.identityAmbiguous === true ? { identityAmbiguous: true } : {}), ...(member === undefined ? {} :
            { membership: { tabId: member.tabId, generation: member.generation } }) });
        } catch {
          // A malformed row is never inserted. Never log its fields.
          continue;
        }
      }
      const rejected = candidates.size !== data.rows.length;
      // A per-site deletion during startup must not erase unrelated records or
      // allow late session data to replace the user's newer edits.
      const validated = [...candidates.values()].filter(row =>
        !this.clearedDuringLoad.has(row.source) && !this.leadById.has(row.lead.id));
      if (rejected) this.issue = 'session_invalid_rows';
      const sources = new Set(validated.map(row => row.source));
      if (Array.isArray(data.evictions)) {
        for (const entry of data.evictions as unknown[]) {
          if (!Array.isArray(entry) || entry.length !== 3) continue;
          const [origin, total, pinned] = entry as unknown[];
          if (typeof origin !== 'string' || !sources.has(origin) || typeof total !== 'number' ||
              typeof pinned !== 'number' || !Number.isSafeInteger(total) || !Number.isSafeInteger(pinned) ||
              pinned < 0 || total < pinned || total === 0) continue;
          this.evictions.set(origin, { total, pinned });
        }
      }
      let detached = false;
      for (const row of validated) {
        const removed = row.membership !== undefined && this.detachedDuringLoad.has(row.membership.tabId);
        this.insert(row.source, row.lead, removed ? undefined : row.membership, row.stats, row.identityAmbiguous === true);
        if (removed) detached = true;
      }
      if (detached || rejected || repairedCredential) this.scheduleSave();
    } catch {
      if (this.resetDuringLoad) return;
      this.issue = 'session_restore';
      this.unreadSession = true;
    }
  }

  // A reset must run after every outstanding save, including a slow browser write.
  private queueWrite(write: () => Promise<void>): void {
    this.writes = this.writes.then(write).catch(() => {
      this.writeFailures++;
      this.issue = 'session_write';
    });
  }

  public flushSession(): Promise<void> {
    if (this.loading && !this.resetDuringLoad) {
      return this.ready.then(() => this.flushSession());
    }
    if (this.saveTimeout !== null) {
      clearTimeout(this.saveTimeout);
      this.saveTimeout = null;
      this.queueWrite(() => this.persistToSession());
    }
    return this.writes;
  }

  private scheduleSave(): void {
    ++this.revision;
    if (!this.hasStorageSession()) return;
    if (this.saveTimeout !== null) clearTimeout(this.saveTimeout);
    this.saveTimeout = setTimeout(() => {
      // Keep the timer identifiable until flushSession has waited for hydration.
      void this.flushSession();
    }, 150);
  }

  private async persistToSession(): Promise<void> {
    if (!this.hasStorageSession()) return;
    const revision = this.revision;
    if (this.unreadSession) {
      this.writeFailures++;
      return;
    }
    const rows: StoredRow[] = [];
    // Serialize by source in eviction order, even when a duplicate moved to the recent end.
    for (const [source, leads] of this.originLeads) {
      for (const lead of leads) {
        const membership = this.membership.get(lead.id);
        const stats = this.observationStats.get(lead.id);
        // A live result can have been attached after insertion.
        const { credentialCheck: raw, ...fields } = lead;
        const credentialCheck = sanitizeCredentialCheck(raw);
        rows.push({ source, lead: { ...fields, ...(credentialCheck ? { credentialCheck } : {}) }, ...(stats ? { stats: { ...stats } } : {}),
          ...(this.ambiguousIdentity.has(lead.id) ? { identityAmbiguous: true } : {}),
          ...(membership ? { membership } : {}) });
      }
    }
    try {
      const evictions = Array.from(this.evictions, ([origin, counts]) => [origin, counts.total, counts.pinned]);
      await chrome.storage.session.set({ [SESSION_STORAGE_KEY]: { version: 3, rows, evictions } });
      if (revision === this.revision && this.issue === 'session_write') this.issue = null;
    } catch {
      if (revision !== this.revision) return;
      this.writeFailures++;
      this.issue = 'session_write';
      // Avoid resurrecting a previously evicted or detached record after a quota failure.
      await this.removeCache([SESSION_STORAGE_KEY]);
    }
  }

  private computeDedupKey(source: string, lead: Lead, member?: Membership): string {
    return sha256Hex(JSON.stringify([source, member?.tabId, member?.generation, lead.origin, lead.family,
      lead.ruleId, lead.sourceSensor, lead.url, lead.evidence.location, lead.evidence.preview]));
  }

  private detach(id: string): void {
    const key = this.keys.get(id);
    if (key !== undefined && this.dedupMap.get(key) === id) this.dedupMap.delete(key);
    this.keys.delete(id);
    const member = this.membership.get(id);
    if (member) {
      const ids = this.tabToLeads.get(member.tabId);
      ids?.delete(id);
      if (ids?.size === 0) this.tabToLeads.delete(member.tabId);
      this.membership.delete(id);
    }
  }

  private insert(source: string, lead: Lead, member?: Membership, stats?: ObservationStats, identityAmbiguous = false): void {
    this.observationStats.set(lead.id, stats ?? { firstSeen: lead.timestamp, count: 1 });
    const list = this.originLeads.get(source) ?? [];
    this.originLeads.set(source, list);
    list.push(lead);
    this.leadById.set(lead.id, lead);
    if (identityAmbiguous) this.ambiguousIdentity.add(lead.id);
    else {
      const key = this.computeDedupKey(source, lead, member);
      this.keys.set(lead.id, key);
      this.dedupMap.set(key, lead.id);
    }
    if (member) {
      this.membership.set(lead.id, member);
      const ids = this.tabToLeads.get(member.tabId) ?? new Set<string>();
      ids.add(lead.id);
      this.tabToLeads.set(member.tabId, ids);
    }
    if (list.length <= MAX_LEADS_PER_ORIGIN) return;
    const removed = list.shift();
    if (!removed) return;
    this.observationStats.delete(removed.id);
    this.ambiguousIdentity.delete(removed.id);
    this.detach(removed.id);
    this.leadById.delete(removed.id);
    const counts = this.evictions.get(source) ?? { total: 0, pinned: 0 };
    counts.total = Math.min(Number.MAX_SAFE_INTEGER, counts.total + 1);
    if (removed.pinned === true) counts.pinned = Math.min(Number.MAX_SAFE_INTEGER, counts.pinned + 1);
    this.evictions.set(source, counts);
    this.onLeadRemoved?.(removed.id);
  }

  /**
   * Sanitizes evidence to guarantee it conforms to Masked branding and never leaks raw secrets or query tokens.
   * Enforces pre-storage invariant: all free-text fields and arrays are sanitized and capped before persistence.
   */
  private sanitizeLeadEvidence(lead: Lead): Lead | null {
    if (lead === null || typeof lead !== 'object') return null;
    const familyNorm = normalizeLeadFamily(lead.family);
    if (!familyNorm.valid) return null;

    const id = redactAllSecrets(String(lead.id || '').slice(0, 100));
    const ruleId = redactAllSecrets(String(lead.ruleId || '').slice(0, 50));
    const origin = redactAllSecrets(String(lead.origin || '').slice(0, 200)).toLowerCase();

    const rawPreview = lead.evidence?.preview;
    const rawLoc = lead.evidence?.location;
    const rawUrl = lead.url;
    const preview =
      lead.ruleId === 'MAP-001'
        ? maskLocation(typeof rawPreview === 'string' && rawPreview.length > 0 ? rawPreview : '')
        : maskSecret(typeof rawPreview === 'string' && rawPreview.length > 0 ? rawPreview : '');
    const location = maskLocation(typeof rawLoc === 'string' && rawLoc.length > 0 ? rawLoc : '');
    const url = maskLocation(typeof rawUrl === 'string' ? rawUrl : '');

    const rawTitle = lead.title;
    const title = redactAllSecrets(typeof rawTitle === 'string' ? rawTitle.slice(0, 300) : '');

    const rawContext = lead.evidence?.context;
    const context =
      typeof rawContext === 'string' && rawContext.length > 0
        ? redactAllSecrets(rawContext.slice(0, 1000))
        : undefined;

    const rawNames = lead.evidence?.extractedNames;
    const extractedNames = Array.isArray(rawNames)
      ? rawNames.slice(0, 50).map((n) => redactAllSecrets(String(n).slice(0, 150)))
      : undefined;

    const tags = Array.isArray(lead.tags)
      ? lead.tags.slice(0, 20).map((t) => redactAllSecrets(String(t).slice(0, 50)))
      : [];

    const chainIds = Array.isArray(lead.chainIds)
      ? lead.chainIds.slice(0, 20).map((c) => redactAllSecrets(String(c).slice(0, 50)))
      : undefined;

    const needs = Array.isArray(lead.needs)
      ? lead.needs.slice(0, 20).map((n) => redactAllSecrets(String(n).slice(0, 300)))
      : [];

    const doesNotProve = Array.isArray(lead.doesNotProve)
      ? lead.doesNotProve.slice(0, 20).map((d) => redactAllSecrets(String(d).slice(0, 300)))
      : [];

    const remediation =
      typeof lead.remediation === 'string' && lead.remediation.length > 0
        ? redactAllSecrets(lead.remediation.slice(0, 1000))
        : undefined;

    const family: LeadFamily = familyNorm.family;
    const tier = VALID_TIERS.has(lead.tier) ? lead.tier : 'whisper';
    const potential = VALID_POTENTIALS.has(lead.potential) ? lead.potential : 'info';
    const sourceSensor = VALID_SENSORS.has(lead.sourceSensor) ? lead.sourceSensor : 'S2';
    const scopeStatus = VALID_SCOPES.has(lead.scopeStatus) ? lead.scopeStatus : 'unknown';
    const confidence = typeof lead.confidence === 'number' && Number.isFinite(lead.confidence)
      ? Math.min(1.0, Math.max(0.0, lead.confidence))
      : 0.8;
    const timestamp = typeof lead.timestamp === 'number' && lead.timestamp >= 0 && Number.isFinite(new Date(lead.timestamp).getTime())
      ? lead.timestamp
      : Date.now();
    const triageState = lead.triageState && VALID_TRIAGE_STATES.has(lead.triageState)
      ? lead.triageState
      : undefined;

    const facts = sanitizeFacts(lead.facts);
    const verdict = sanitizeVerdict(lead.verdict);
    const credentialCheck = sanitizeCredentialCheck(lead.credentialCheck);
    const subtype = typeof lead.subtype === 'string' && lead.subtype.length > 0
      ? redactAllSecrets(lead.subtype.slice(0, 64))
      : undefined;
    const resourceClass = typeof lead.resourceClass === 'string' && lead.resourceClass.length > 0
      ? redactAllSecrets(lead.resourceClass.slice(0, 64))
      : undefined;
    const mediaObservation = sanitizeMediaObservation(lead.mediaObservation, { includeIdentity: true });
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
        ...(context !== undefined ? { context } : {}),
        ...(extractedNames !== undefined ? { extractedNames } : {}),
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
      ...(triageState === 'false_positive' && isFalsePositiveReason(lead.triageReason)
        ? { triageReason: lead.triageReason } : {}),
      ...(remediation !== undefined ? { remediation } : {}),
      ...(facts !== undefined ? { facts } : {}),
      ...(verdict !== undefined ? { verdict } : {}),
      ...(credentialCheck !== undefined ? { credentialCheck } : {}),
      ...(subtype !== undefined ? { subtype } : {}),
      ...(resourceClass !== undefined ? { resourceClass } : {}),
      ...(mediaObservation !== undefined ? { mediaObservation } : {}),
    };
  }

  /**
   * Adds or updates a lead, enforcing LRU bounds and deduplication.
   * Returns the ID of the surviving lead in the store (may differ from rawLead.id
   * when the lead merges into an existing duplicate). Returns undefined if dropped.
   */
  public addLead(rawLead: Lead, tabId?: number, generation?: number, declaringOrigin?: string): string | undefined {
    if (rawLead === null || typeof rawLead !== 'object' || rawLead.scopeStatus === 'out-of-scope') return undefined;
    const lead = this.sanitizeLeadEvidence(rawLead);
    if (!lead || !validOrigin(lead.origin)) return undefined;
    // Masking intentionally collapses sensitive values. Equality of the minimized
    // identity fields is not proof that observations refer to the same record.
    const rawEvidence = rawLead.evidence ?? { preview: '', location: '' };
    const identityAmbiguous =
      (typeof rawLead.url === 'string' && maskLocation(rawLead.url) !== rawLead.url) ||
      (typeof rawEvidence.location === 'string' && maskLocation(rawEvidence.location) !== rawEvidence.location) ||
      (typeof rawEvidence.preview === 'string' &&
        (rawLead.ruleId === 'MAP-001' ? maskLocation(rawEvidence.preview) : maskSecret(rawEvidence.preview)) !== rawEvidence.preview);
    const member = tabId === undefined ? undefined : {
      tabId, generation: generation ?? this.tabGenerationResolver?.(tabId) ?? 0,
    };
    if (member && (!Number.isSafeInteger(member.tabId) || member.tabId < 0 ||
        !Number.isSafeInteger(member.generation) || member.generation < 0 ||
        (this.tabGenerationResolver && member.generation !== this.tabGenerationResolver(member.tabId)))) return undefined;
    const source = member && this.sourceResolver ? this.sourceResolver(member.tabId, member.generation) :
      declaringOrigin ?? lead.origin;
    if (!validOrigin(source)) return undefined;
    const key = this.computeDedupKey(source, lead, member);
    const id = identityAmbiguous ? undefined : this.dedupMap.get(key);
    const existing = id === undefined ? undefined : this.leadById.get(id);
    if (existing) {
      const stats = this.observationStats.get(existing.id);
      if (stats) {
        stats.firstSeen = Math.min(stats.firstSeen, lead.timestamp);
        stats.count = Math.min(MAX_OBSERVATIONS, stats.count + 1);
      }
      existing.timestamp = Math.max(existing.timestamp, lead.timestamp);
      // Enrich missing sanitized context without mutating reviewer decisions or inflating verdicts.
      if ((existing.evidence.context ?? '').length === 0 && lead.evidence.context !== undefined && lead.evidence.context.length > 0) {
        existing.evidence = { ...existing.evidence, context: lead.evidence.context };
      }
      const list = this.originLeads.get(source);
      const index = list?.indexOf(existing) ?? -1;
      if (list && index >= 0) {
        list.splice(index, 1);
        list.push(existing);
      }
      this.scheduleSave();
      return existing.id;
    }

    // Worker IDs never come from a page. Standalone importers can keep unique legacy IDs.
    if ((member && this.sourceResolver) || !lead.id || this.leadById.has(lead.id)) {
      lead.id = 'LD-' + crypto.randomUUID();
    }
    lead.priority = calculateLeadPriority(lead);
    this.insert(source, lead, member, undefined, identityAmbiguous);
    this.scheduleSave();
    return lead.id;
  }

  public clearTabAssociations(tabId: number, preserveGeneration?: number): void {
    const ids = this.tabToLeads.get(tabId);
    if (this.loading) this.detachedDuringLoad.add(tabId);
    if (!ids) return;
    for (const id of ids) {
      if (preserveGeneration === undefined || this.membership.get(id)?.generation !== preserveGeneration) this.detach(id);
    }
    this.scheduleSave();
  }

  private pastRows(source: string): Lead[] {
    return (this.originLeads.get(source) ?? []).filter(row => !this.membership.has(row.id));
  }

  /** Separate from the current page and other open tabs. Do not send paths, previews or IDs. */
  public sessionHistory(source: string): SessionHistorySummary {
    const rows = this.pastRows(source);
    const { total, pinned, notice } = this.retention(source);
    const summary: SessionHistorySummary = {
      count: rows.length, pinned: 0, firstSeen: null, lastSeen: null, observations: {},
      capped: false, evicted: total, evictedPinned: pinned, notice, revision: '',
    };
    for (const row of rows) {
      const stats = this.observationStats.get(row.id);
      const firstSeen = stats?.firstSeen ?? row.timestamp;
      const count = stats?.count ?? 1;
      if (row.pinned === true) summary.pinned++;
      summary.firstSeen = Math.min(firstSeen, summary.firstSeen ?? firstSeen);
      summary.lastSeen = Math.max(row.timestamp, summary.lastSeen ?? row.timestamp);
      summary.observations[row.sourceSensor] = (summary.observations[row.sourceSensor] ?? 0) + count;
      if (count === MAX_OBSERVATIONS) summary.capped = true;
    }
    this.historyApprovals.delete(source);
    if (rows.length) {
      summary.revision = crypto.randomUUID();
      this.historyApprovals.set(source, {
        token: summary.revision, expires: Date.now() + 60_000, ids: rows.map(row => row.id),
      });
    }
    return summary;
  }

  public async clearSessionHistory(source: string, revision: string): Promise<boolean> {
    const approval = this.historyApprovals.get(source);
    if (!approval || approval.token !== revision || Date.now() >= approval.expires) return false;
    this.historyApprovals.delete(source);
    const rows = this.pastRows(source);
    if (rows.length !== approval.ids.length || rows.some((row, i) => row.id !== approval.ids[i])) return false;
    const retained = (this.originLeads.get(source) ?? []).filter(row => this.membership.has(row.id));
    if (retained.length) this.originLeads.set(source, retained);
    else this.originLeads.delete(source);
    this.evictions.delete(source);
    for (const row of rows) {
      this.detach(row.id);
      this.leadById.delete(row.id);
      this.observationStats.delete(row.id);
      this.ambiguousIdentity.delete(row.id);
      this.onLeadRemoved?.(row.id);
    }
    const failures = this.writeFailures;
    this.scheduleSave();
    await this.flushSession();
    return this.writeFailures === failures;
  }

  public getLeadsForOrigin(origin: string): Lead[] {
    const leads = this.originLeads.get(origin) ?? [];
    return [...leads];
  }

  public getLeadsForTab(tabId: number, origin: string): Lead[] {
    const ids = this.tabToLeads.get(tabId);
    if (!ids || !validOrigin(origin)) return [];
    const generation = this.tabGenerationResolver?.(tabId);
    if (this.sourceResolver && generation !== undefined && this.sourceResolver(tabId, generation) !== origin) return [];
    return (this.originLeads.get(origin) ?? []).filter(lead => ids.has(lead.id) &&
      (generation === undefined || this.membership.get(lead.id)?.generation === generation));
  }

  public getLead(id: string): Lead | undefined {
    return this.leadById.get(id);
  }

  public getAllLeads(): Lead[] {
    return Array.from(this.leadById.values());
  }

  public clearForOrigin(origin: string): void {
    if (this.loading) this.clearedDuringLoad.add(origin);
    this.historyApprovals.delete(origin);
    for (const lead of this.originLeads.get(origin) ?? []) {
      this.observationStats.delete(lead.id);
      this.ambiguousIdentity.delete(lead.id);
      this.detach(lead.id);
      this.leadById.delete(lead.id);
      this.onLeadRemoved?.(lead.id);
    }
    this.originLeads.delete(origin);
    this.evictions.delete(origin);
    this.scheduleSave();
  }

  public clearAll(): void {
    if (this.loading) this.resetDuringLoad = true;
    ++this.revision;
    if (this.saveTimeout !== null) clearTimeout(this.saveTimeout);
    this.saveTimeout = null;
    this.issue = null;
    this.unreadSession = false;
    this.historyApprovals.clear();
    this.observationStats.clear();
    this.ambiguousIdentity.clear();
    this.evictions.clear();
    this.originLeads.clear();
    this.leadById.clear();
    this.dedupMap.clear();
    this.keys.clear();
    this.tabToLeads.clear();
    this.membership.clear();
    this.onCleared?.();
    if (this.hasStorageSession()) {
      this.queueWrite(() => this.removeCache([SESSION_STORAGE_KEY, LEGACY_KEY]));
    }
  }

  /** Stores a verification verdict (e.g. the result of an active check) on a lead. */
  private matchesExpectedContext(id: string, lead: Lead, expected?: { tabId?: number; generation?: number; origin?: string }): boolean {
    if (!expected) return true;
    if (expected.origin !== undefined && lead.origin !== expected.origin) return false;
    if (expected.tabId === undefined && expected.generation === undefined) return true;
    const member = this.membership.get(id);
    if (!member) return false;
    if (expected.tabId !== undefined && member.tabId !== expected.tabId) return false;
    if (expected.generation !== undefined && member.generation !== expected.generation) return false;
    if (this.tabGenerationResolver && member.generation !== this.tabGenerationResolver(member.tabId)) return false;
    return true;
  }

  public setVerdict(id: string, verdict: LeadVerdict, expectedContext?: { tabId?: number; generation?: number; origin?: string }): boolean {
    const lead = this.leadById.get(id);
    if (!lead || !this.matchesExpectedContext(id, lead, expectedContext)) return false;
    const clean = sanitizeVerdict(verdict);
    if (clean === undefined) return false;
    lead.verdict = clean;
    lead.priority = calculateLeadPriority(lead);
    this.scheduleSave();
    return true;
  }

  public updateLeadTriage(
    id: string, state?: Lead['triageState'], pinned?: boolean, reason?: Lead['triageReason'], expectedContext?: { tabId?: number; generation?: number; origin?: string },
  ): boolean {
    const lead = this.leadById.get(id);
    if (!lead || !this.matchesExpectedContext(id, lead, expectedContext) || (state !== undefined && !VALID_TRIAGE_STATES.has(state))) return false;
    if (state === 'false_positive' && !isFalsePositiveReason(reason)) return false;
    if (state !== undefined) {
      lead.triageState = state;
      if (state === 'false_positive') lead.triageReason = reason;
      else delete lead.triageReason;
    }
    if (typeof pinned === 'boolean') lead.pinned = pinned;
    lead.priority = calculateLeadPriority(lead);
    this.scheduleSave();
    return true;
  }
}

export const globalLeadStore = new LeadStore();
