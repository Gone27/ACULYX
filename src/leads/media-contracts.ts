/**
 * Phase 0 binding contracts, quotas, versioning, and allowlists for V1 Media & Document Exposure Detection.
 * Passive inventory only: V1 stays within family F8 (`subtype: 'media-resource'`) with zero network fetches,
 * zero body capture, zero CSS url() scraping, zero primary score impact, and zero raw URL persistence.
 */

export const MEDIA_SPEC_VERSION = '1.0' as const;

/** Default TTL for local scoped media dismissals: 7 days (aligned with retainHistoryDays). */
export const MEDIA_DISMISSAL_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/** V1 CSS url() support decision: omitted in V1 and surfaced explicitly as a coverage limitation. */
export const MEDIA_CSS_URL_SUPPORTED = false as const;
export const MEDIA_UNSUPPORTED_SOURCES = [
  ...(!MEDIA_CSS_URL_SUPPORTED ? ['CSS url() styles omitted in V1'] : []),
  'Cross-origin iframe DOM & external stylesheets omitted',
  'Service Worker cache & IndexedDB contents omitted',
] as const;

export const MEDIA_LIMITS = {
  maxUrlCodeUnits: 4096,
  maxRawPerDocument: 2000,
  rawImageWorkCapPerDocument: 400,
  maxRetainedPerDocument: 500,
  maxSourceNameLen: 64,
  maxMimeLen: 128,
  maxInitiatorTypeLen: 32,
  maxBasenameLen: 180,
  maxGroupIdLen: 48,
  maxContextTokens: 12,
  maxJsonLdNodes: 64,
  quotas: {
    documents: 150,
    manifestsAndSidecars: 125,
    audioVideo: 100,
    images: 75,
    unknownOther: 50,
  },
} as const;

export type MediaQuotaBucket = keyof typeof MEDIA_LIMITS.quotas;

export type MediaResourceClass =
  | 'image'
  | 'audio'
  | 'video'
  | 'manifest'
  | 'pdf'
  | 'office'
  | 'sidecar'
  | 'archive'
  | 'config'
  | 'unknown';

export type MediaObservedVia =
  | 'dom-attribute'
  | 'srcset'
  | 'link-element'
  | 'metadata-tag'
  | 'json-ld'
  | 'microdata'
  | 'player-config'
  | 'rss-atom'
  | 'resource-timing'
  | 'webrequest-response';

export type MediaObservationKind =
  | 'declared-reference'
  | 'resource-timing-entry'
  | 'response-metadata';

export type MediaRelationType =
  | 'explicit-reference'
  | 'same-media-element'
  | 'exact-observed-id'
  | 'weak-rendition-name'
  | 'same-page-context'
  | 'unknown';

export type MediaRelationStrength = 'strong' | 'moderate' | 'weak' | 'none';

export type MediaSignedUrlFamily =
  | 'aws-sigv4'
  | 'gcp-signed'
  | 'cloudfront'
  | 'azure-sas'
  | 'generic-token'
  | 'none';

export type MediaEvidenceStage =
  | 'observed'
  | 'classified'
  | 'correlated'
  | 'potential-exposure';

export type MediaRuleCategory =
  | 'token'
  | 'query'
  | 'context'
  | 'class'
  | 'conflict'
  | 'header'
  | 'observation';

export interface MediaRuleMatch {
  ruleId: string;
  category: MediaRuleCategory;
  detail: string;
}

export const VALID_MEDIA_CLASSES: ReadonlySet<string> = new Set<MediaResourceClass>([
  'image',
  'audio',
  'video',
  'manifest',
  'pdf',
  'office',
  'sidecar',
  'archive',
  'config',
  'unknown',
]);

export const VALID_MEDIA_OBSERVED_VIA: ReadonlySet<string> = new Set<MediaObservedVia>([
  'dom-attribute',
  'srcset',
  'link-element',
  'metadata-tag',
  'json-ld',
  'microdata',
  'player-config',
  'rss-atom',
  'resource-timing',
  'webrequest-response',
]);

export const VALID_MEDIA_OBSERVATION_KINDS: ReadonlySet<string> = new Set<MediaObservationKind>([
  'declared-reference',
  'resource-timing-entry',
  'response-metadata',
]);

export const VALID_MEDIA_RELATION_TYPES: ReadonlySet<string> = new Set<MediaRelationType>([
  'explicit-reference',
  'same-media-element',
  'exact-observed-id',
  'weak-rendition-name',
  'same-page-context',
  'unknown',
]);

export const VALID_MEDIA_RELATION_STRENGTHS: ReadonlySet<string> = new Set<MediaRelationStrength>([
  'strong',
  'moderate',
  'weak',
  'none',
]);

export const VALID_MEDIA_SIGNED_FAMILIES: ReadonlySet<string> = new Set<MediaSignedUrlFamily>([
  'aws-sigv4',
  'gcp-signed',
  'cloudfront',
  'azure-sas',
  'generic-token',
  'none',
]);

/** Curated data-* attribute token set from §14 & §16.6 (never scrape arbitrary data-* values). */
export const MEDIA_DATA_ATTR_TOKENS: ReadonlySet<string> = new Set([
  'original',
  'full',
  'master',
  'source',
  'download',
  'poster',
  'preview',
  'thumbnail',
  'thumb',
  'caption',
  'subtitle',
  'transcript',
  'manifest',
  'asset',
  'media',
]);

/** Allowed <link rel> tokens for preload/prefetch/alternate/enclosure resource hints (§14). */
export const MEDIA_ALLOWED_LINK_RELS: ReadonlySet<string> = new Set([
  'preload',
  'prefetch',
  'alternate',
  'enclosure',
  'icon',
  'apple-touch-icon',
]);

/** Allowed preload/prefetch `as` values when link rel is preload/prefetch. */
export const MEDIA_ALLOWED_LINK_AS: ReadonlySet<string> = new Set([
  'document',
  'video',
  'audio',
  'track',
  'image',
  'fetch',
]);

/** Allowed metadata property/name keys from §14. */
export const MEDIA_ALLOWED_META_NAMES: ReadonlySet<string> = new Set([
  'og:image',
  'og:image:secure_url',
  'og:video',
  'og:video:secure_url',
  'og:audio',
  'og:audio:secure_url',
  'twitter:image',
  'twitter:image:src',
  'twitter:player:stream',
]);

/** Allowed JSON-LD fields (§14). */
export const MEDIA_ALLOWED_JSONLD_KEYS: ReadonlySet<string> = new Set([
  '@graph',
  'contenturl',
  'embedurl',
  'thumbnailurl',
  'associatedmedia',
  'encoding',
]);

/** Case-insensitive query key markers for redaction & provider family inference (§16.8 & §16.11). */
export const MEDIA_SENSITIVE_QUERY_KEYS: ReadonlySet<string> = new Set([
  'sig',
  'signature',
  'token',
  'access_token',
  'id_token',
  'jwt',
  'key',
  'api_key',
  'apikey',
  'auth',
  'authorization',
  'credential',
  'expires',
  'expiry',
  'policy',
  'key-pair-id',
  'se',
  'sp',
  'sv',
  'sr',
  'st',
  'ssig',
  'googleaccessid',
]);

/** Allowed non-secret representation query flags (§16.11). */
export const MEDIA_REPRESENTATION_FLAGS: ReadonlySet<string> = new Set([
  'download=1',
  'download=true',
  'raw=1',
  'raw=true',
  'dl=1',
  'dl=true',
  'original=1',
  'original=true',
  'full=1',
  'full=true',
  'size=large',
  'size=original',
  'size=full',
  'size=raw',
]);

/** Exact hosted office/doc service hostnames (never substring match `google.com`). */
export const MEDIA_HOSTED_DOC_HOSTS: ReadonlySet<string> = new Set([
  'docs.google.com',
  'drive.google.com',
  'sheets.google.com',
  'slides.google.com',
  'onedrive.live.com',
  'view.officeapps.live.com',
  'sharepoint.com',
]);

/** Transient candidate extracted cleanly by S2 DOM collector (raw URL exists transiently for classification/redaction only). */
export interface RawDomResourceCandidate {
  /** Bounded candidate string resolved against baseURI by collector (max 4096 code units). */
  rawUrl: string;
  observedVia: MediaObservedVia;
  observationKind: MediaObservationKind;
  sourceName: string;
  initiatorType?: string | undefined;
  groupId?: string | undefined;
  relationHint?: 'poster' | 'source' | 'track' | 'thumbnail' | 'original' | 'download' | 'preview' | undefined;
  descriptor?: string | undefined;
  declaredMime?: string | undefined;
  contextHint?: string | undefined;
  /** Coarse expiry duration bucket computed locally before masking raw query parameters. */
  expiryBucketHint?: 'none' | 'short' | 'medium' | 'long' | 'unknown' | undefined;
  /** True when the candidate came from an opaque blob: element. Token is stripped before storage. */
  isOpaqueBlob?: boolean | undefined;
}

export interface MediaSourceLedgerEntry {
  visited: number;
  invalid: number;
  unsupported: number;
  exactRepeat: number;
  budgetDrop: number;
  admitted: number;
}

export type MediaSourceLedger = Partial<Record<MediaObservedVia, MediaSourceLedgerEntry>>;

export interface DomResourceCollectionPayload {
  sourceLedger?: MediaSourceLedger | undefined;
  collectorDropsBySource?: Partial<Record<MediaObservedVia, number>> | undefined;
  mediaSpecVersion: typeof MEDIA_SPEC_VERSION;
  documentGeneration: number;
  routeGeneration: number;
  rawCandidateCount: number;
  droppedAtCollector: number;
  /** Exact minimized repeats collapsed before consuming admission capacity. */
  exactRepeatCount?: number | undefined;
  /** Nonempty references rejected during safe URL minimization. */
  invalidCandidateCount?: number | undefined;
  /** Resource timing entries omitted by bounded sampling; entries are not otherwise inspected. */
  timingUnsampledCount?: number | undefined;
  imageDrops?: number | undefined;
  timingBufferFull?: boolean | undefined;
  candidates: RawDomResourceCandidate[];
}

export interface MediaResponseMetadataHint {
  url: string;
  mimeType?: string | undefined;
  contentDispositionFilename?: string | undefined;
  contentLengthBucket?: 'tiny' | 'small' | 'medium' | 'large' | 'xlarge' | 'unknown' | undefined;
  etagValidatorShape?: 'weak' | 'strong' | 'unknown' | undefined;
  etagDigest?: string | undefined;
  cacheControlSummary?: 'public' | 'private' | 'no-store' | 'no-cache' | 'other' | undefined;
  linkTargets?: string[] | undefined;
  infraHeaderPresent?: boolean | undefined;
  statusCode?: number | undefined;
}

/** Persistent sanitized F8 media observation payload mapped from ResourceObservationV1 (§16.9). */
export interface MediaObservationMetadata {
  mediaSpecVersion: typeof MEDIA_SPEC_VERSION;
  /** Resource class ('pdf' | 'office' | 'manifest' | etc.); preserves unknown future classes without coercion. */
  resourceClass: string;
  /** Lead subtype ('media-resource' in V1); preserves unknown future subtypes without coercion. */
  subtype: string;
  observedVia: MediaObservedVia;
  observationKind: MediaObservationKind;
  sourceName?: string | undefined;
  initiatorType?: string | undefined;
  sanitizedUrl: string;
  /** Pseudonymous SHA-256 identity — NOT anonymization; omitted from external exports by default. */
  identity?: string | undefined;
  /** Count of distinct transient raw variants (e.g., query tokens) sharing sanitized identity. */
  variantCount?: number | undefined;
  mimeType?: string | undefined;
  suffixClass?: string | undefined;
  hostedService?: boolean | undefined;
  classificationConflict?: boolean | undefined;
  evidenceStage: MediaEvidenceStage;
  hadQuery: boolean;
  sensitiveQueryKeyPresent: boolean;
  queryRedacted: boolean;
  signedUrlFamily: MediaSignedUrlFamily;
  representationFlags?: string[] | undefined;
  listingQueryClue?: boolean | undefined;
  expiryBucket?: 'none' | 'short' | 'medium' | 'long' | 'unknown' | undefined;
  sizeBucket?: 'tiny' | 'small' | 'medium' | 'large' | 'xlarge' | 'unknown' | undefined;
  etagShape?: 'weak' | 'strong' | 'unknown' | undefined;
  dispositionMismatch?: boolean | undefined;
  basenameMismatch?: boolean | undefined;
  declaredReferenceObserved?: boolean | undefined;
  /** True when seen in PerformanceResourceTiming; false means absent from bounded timing buffer, NOT un-fetched. */
  resourceTimingEntryObserved?: boolean | undefined;
  responseMetadataObserved?: boolean | undefined;
  matchedRules?: MediaRuleMatch[] | undefined;
  relationType?: MediaRelationType | undefined;
  relationStrength?: MediaRelationStrength | undefined;
  relatedSanitizedUrl?: string | undefined;
  relationGroupId?: string | undefined;
  evidenceStates: Array<
    | 'observed-in-page'
    | 'declared-reference'
    | 'browser-resource-entry'
    | 'response-metadata-observed'
    | 'relationship-inferred'
    | 'access-not-checked'
  >;
  scopeStatus: 'in-scope' | 'out-of-scope' | 'unknown';
  documentGeneration: number;
  routeGeneration: number;
  observedAt: number;
  isBareImage?: boolean | undefined;
  hasSensitiveContextClue?: boolean | undefined;
}

export interface MediaOverflowSummary {
  sourceLedger?: MediaSourceLedger | undefined;
  workerRejected?: number | undefined;
  duplicateMerged?: number | undefined;
  newAdmitted?: number | undefined;
  evictedByQuota?: number | undefined;
  collectorDropsBySource?: Partial<Record<MediaObservedVia, number>> | undefined;
  rawAttempted?: number | undefined;
  rawObserved: number;
  retainedTotal: number;
  droppedTotal: number;
  droppedByClass: Record<MediaQuotaBucket, number>;
  incomplete: boolean;
}

export interface MediaCoverageSummary {
  mediaSpecVersion: typeof MEDIA_SPEC_VERSION;
  enabled: boolean;
  documentGeneration: number;
  routeGeneration: number;
  overflow: MediaOverflowSummary;
  countsByClass: Record<MediaQuotaBucket, number>;
  bareImageCount: number;
  actionableCount: number;
  conflictingImageCount?: number | undefined;
  unsupportedSources: string[];
  blindSpots: string[];
}

export interface MediaDismissalRecord {
  key: string;
  topOrigin: string;
  resourceClass: string;
  identity: string;
  specVersion: string;
  sanitizedUrl: string;
  dismissedAt: number;
  expiresAt: number;
}
