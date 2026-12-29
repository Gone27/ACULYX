/**
 * Pure deterministic sidecar-to-primary correlation and response-header clue extraction (§6 & §16.11).
 *
 * Security & network boundary: MUST NOT import or call fetch, XHR, WebSocket, or browser extension APIs.
 * Never constructs guessed "original" URLs or correlates blob: tokens across manifests.
 */

import { sha256Hex, maskLocation, maskSecret } from '../sieve/mask';
import type { Lead } from '../types';
import {
  MEDIA_LIMITS,
  MEDIA_REPRESENTATION_FLAGS,
  type MediaObservationMetadata,
  type MediaResponseMetadataHint,
  type MediaRelationType,
  type MediaRelationStrength,
} from '../media-contracts';

const CONTENT_DISPOSITION_FILENAME_STAR_RE = /(?:^|;)\s*filename\*\s*=\s*(?:utf-8''|iso-8859-1'')?([^;\s]+)/i;
const CONTENT_DISPOSITION_FILENAME_RE = /(?:^|;)\s*filename\s*=\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|([^;\s]*))/i;
const RENDITION_STEM_SUFFIX_RE = /(?:[-_](?:thumb|thumbnail|small|sm|medium|med|large|lg|xl|preview|original|orig|master|full|cover|poster|\d+x\d+|\d+w|w\d+|\d{3,4}p)|@[1-4]x)$/i;
const RENDITION_TOKEN_RE = /(?:[-_](thumb|thumbnail|small|sm|medium|med|large|lg|xl|preview|original|orig|master|full|cover|poster|\d+x\d+|\d+w|w\d+|\d{3,4}p)|@([1-4]x))$/i;
const CONTENT_RANGE_BYTES_RE = /^bytes\s+(?:(\d+)-(\d+)|\*)\/(\d+|\*)$/i;
const INFRA_HEADER_KEYS = ['via', 'x-cache', 'x-served-by', 'x-amz-cf-id', 'x-origin', 'x-backend'] as const;

export type RenditionTokenClass =
  | 'thumbnail'
  | 'size-variant'
  | 'density'
  | 'original-or-master'
  | 'rendition-tier'
  | 'none';

export interface ObservedRenditionClue {
  origin: string;
  collectionPrefix: string;
  stem: string;
  ext: string;
  tokenClass: RenditionTokenClass;
  tokenValue?: string | undefined;
}

export interface ParsedLinkEntry {
  target: string;
  rel: string[];
}

/** Safe RFC 6266 / RFC 5987 Content-Disposition filename parser with basename sanitization (§16.4). */
export function parseContentDispositionFilename(rawHeader: string | undefined): string | undefined {
  if (typeof rawHeader !== 'string' || rawHeader.length === 0 || rawHeader.length > 1024) return undefined;

  let candidate: string | undefined;
  const starMatch = CONTENT_DISPOSITION_FILENAME_STAR_RE.exec(rawHeader);
  if (starMatch?.[1] !== undefined && starMatch[1].length > 0) {
    try {
      candidate = decodeURIComponent(starMatch[1]);
    } catch {
      candidate = starMatch[1];
    }
  } else {
    const plainMatch = CONTENT_DISPOSITION_FILENAME_RE.exec(rawHeader);
    const rawQuoted = plainMatch?.[1];
    const rawUnquoted = plainMatch?.[2];
    if (rawQuoted !== undefined) {
      candidate = rawQuoted.replace(/\\(.)/g, '$1');
    } else if (rawUnquoted !== undefined) {
      candidate = rawUnquoted;
    }
  }

  if (candidate === undefined || candidate.length === 0) return undefined;
  const cleaned = candidate
    .replace(/[\r\n\x00-\x1f]/g, '')
    .split(/[/\\]/)
    .pop()
    ?.trim();
  if (cleaned === undefined || cleaned.length === 0) return undefined;
  return cleaned.slice(0, 180);
}

/** Bucket byte lengths into coarse size categories (§16.11). */
export function bucketByteLength(bytes: number | undefined): MediaResponseMetadataHint['contentLengthBucket'] {
  if (bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return 'unknown';
  if (bytes < 4 * 1024) return 'tiny';
  if (bytes < 64 * 1024) return 'small';
  if (bytes < 1024 * 1024) return 'medium';
  if (bytes < 16 * 1024 * 1024) return 'large';
  return 'xlarge';
}

/** Extract coarse Content-Length / validated Content-Range bytes without retaining response bodies. */
export function parseSizeBucketFromHeaders(headers: Record<string, string>): MediaResponseMetadataHint['contentLengthBucket'] {
  const range = headers['content-range'];
  if (typeof range === 'string') {
    const m = CONTENT_RANGE_BYTES_RE.exec(range.trim());
    if (m !== null) {
      const startStr = m[1];
      const endStr = m[2];
      const totalStr = m[3];
      const rangeValid = startStr === undefined || endStr === undefined || (
        Number.parseInt(startStr, 10) <= Number.parseInt(endStr, 10) &&
        (totalStr === undefined || totalStr === '*' || Number.parseInt(endStr, 10) < Number.parseInt(totalStr, 10))
      );
      if (rangeValid && totalStr !== undefined && /^\d+$/.test(totalStr)) {
        return bucketByteLength(Number.parseInt(totalStr, 10));
      }
      // Valid partial byte-range header without known total (bytes start-end/*) falls back cleanly
    }
  }
  const len = headers['content-length'];
  if (typeof len === 'string' && /^\d+$/.test(len.trim())) {
    return bucketByteLength(Number.parseInt(len.trim(), 10));
  }
  return 'unknown';
}

/** Parse bounded validator category from an observed ETag (without claiming MD5 or multipart identity). */
export function parseEtagHint(rawEtag: string | undefined): {
  shape: 'weak' | 'strong' | 'unknown';
  digest?: string;
} {
  if (typeof rawEtag !== 'string') return { shape: 'unknown' };
  const trimmed = rawEtag.trim().slice(0, 256);
  if (!trimmed) return { shape: 'unknown' };
  const isWeak = /^w\//i.test(trimmed);
  return {
    shape: isWeak ? 'weak' : (trimmed.startsWith('"') ? 'strong' : 'unknown'),
    digest: sha256Hex(trimmed).slice(0, 16),
  };
}

function splitLinkHeaderMembers(rawLink: string, maxMembers = 16): string[] {
  const members: string[] = [];
  let start = 0;
  let inAngles = false;
  let inQuotes = false;
  let escaped = false;

  for (let i = 0; i < rawLink.length; i += 1) {
    const ch = rawLink[i];
    if (inQuotes) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
      continue;
    }
    if (ch === '<') {
      inAngles = true;
      continue;
    }
    if (ch === '>') {
      inAngles = false;
      continue;
    }
    if (ch === ',' && !inAngles) {
      members.push(rawLink.slice(start, i));
      start = i + 1;
      if (members.length >= maxMembers) {
        return members;
      }
    }
  }

  if (members.length < maxMembers && start <= rawLink.length) {
    members.push(rawLink.slice(start));
  }
  return members;
}

/** Parse bounded Link entries with rel attributes from an observed Link header (§16.11). */
export function parseLinkEntries(rawLink: string | undefined): ParsedLinkEntry[] {
  if (typeof rawLink !== 'string' || rawLink.length === 0 || rawLink.length > 2048) return [];
  const entries: ParsedLinkEntry[] = [];
  const parts = splitLinkHeaderMembers(rawLink, 16);
  for (const part of parts) {
    const trimmed = part.trim();
    const match = /^<([^>\s]{1,1024})>(.*)$/.exec(trimmed);
    if (match?.[1] === undefined || match[1].length === 0) continue;
    const params = match[2] ?? '';
    const relMatch = /(?:^|;)\s*rel\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s;]{1,64}))/i.exec(params);
    const rawQuoted = relMatch?.[1]?.replace(/\\(.)/g, '$1');
    const relRaw = rawQuoted ?? relMatch?.[2] ?? '';
    const rel = relRaw.toLowerCase().split(/\s+/).filter(Boolean);
    entries.push({ target: match[1], rel });
  }
  return entries;
}

const ALLOWED_LINK_RELS = new Set(['preload', 'prefetch', 'canonical', 'alternate', 'enclosure']);
const MAX_LINK_TARGETS_PER_RESPONSE = 16;

/**
 * Resolves a Link header target against the observed response URL, enforces http/https only,
 * strips credentials/fragments, and redacts non-flag query values before IPC or storage.
 */
export function sanitizeLinkCandidateUrl(rawTarget: string, baseUrl: string): string | null {
  if (typeof rawTarget !== 'string' || typeof baseUrl !== 'string') return null;
  const trimmed = rawTarget.trim();
  if (trimmed.length === 0 || trimmed.length > MEDIA_LIMITS.maxUrlCodeUnits) return null;
  if (/^(?:javascript|data|file|chrome|chrome-extension|moz-extension|about|blob|mailto):/i.test(trimmed)) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed, baseUrl);
  } catch {
    return null;
  }

  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'http:' && proto !== 'https:') return null;

  parsed.username = '';
  parsed.password = '';
  parsed.hash = '';

  const safeParams = new URLSearchParams();
  let paramCount = 0;
  for (const [k, v] of parsed.searchParams.entries()) {
    paramCount += 1;
    if (paramCount > 48) break;
    const kl = k.toLowerCase();
    const vl = v.trim().toLowerCase();
    const kv = `${kl}=${vl}`;
    if (MEDIA_REPRESENTATION_FLAGS.has(kv)) {
      safeParams.append(k, vl);
    } else if (
      kl === 'format' &&
      (vl === 'pdf' || vl === 'docx' || vl === 'zip' || vl === 'mp4' || vl === 'm3u8' || vl === 'mpd' || vl === 'xlsx' || vl === 'csv')
    ) {
      safeParams.append(k, vl);
    } else if ((kl === 'w' || kl === 'h' || kl === 'width' || kl === 'height') && /^\d{1,5}$/.test(v.trim())) {
      safeParams.append(k, v.trim());
    } else if ((kl === 'q' || kl === 'quality') && /^\d{1,3}$/.test(v.trim())) {
      safeParams.append(k, v.trim());
    } else {
      safeParams.append(k, '***');
    }
  }

  const queryStr = safeParams.toString();
  const sanitized = `${parsed.origin}${parsed.pathname}${queryStr.length > 0 ? `?${queryStr}` : ''}`;
  return sanitized.length <= MEDIA_LIMITS.maxUrlCodeUnits ? sanitized : null;
}

/** Parse relevant bounded, sanitized HTTP(S) media/manifest targets from a Link header (§16.11). */
export function parseLinkTargets(rawLink: string | undefined, baseUrl?: string): string[] {
  const seen = new Set<string>();
  const resolvedBase = typeof baseUrl === 'string' && baseUrl.length > 0 ? baseUrl : undefined;
  for (const entry of parseLinkEntries(rawLink)) {
    if (!(entry.rel.length === 0 || entry.rel.some((r) => ALLOWED_LINK_RELS.has(r)))) continue;
    const target = resolvedBase !== undefined
      ? sanitizeLinkCandidateUrl(entry.target, resolvedBase)
      : (/^https?:\/\//i.test(entry.target.trim()) ? sanitizeLinkCandidateUrl(entry.target, entry.target) : null);
    if (target === null) continue;
    if (!seen.has(target)) {
      seen.add(target);
      if (seen.size >= MAX_LINK_TARGETS_PER_RESPONSE) break;
    }
  }
  return Array.from(seen);
}

/** Build a sanitized MediaResponseMetadataHint directly from an already-observed WebRequest header map. */
export function extractMediaResponseHint(
  url: string,
  statusCode: number,
  headers: Record<string, string>,
): MediaResponseMetadataHint {
  const etag = parseEtagHint(headers.etag);
  const ccRaw = (headers['cache-control'] ?? '').toLowerCase();
  let cacheControlSummary: MediaResponseMetadataHint['cacheControlSummary'] = 'other';
  if (ccRaw.includes('no-store')) cacheControlSummary = 'no-store';
  else if (ccRaw.includes('no-cache')) cacheControlSummary = 'no-cache';
  else if (ccRaw.includes('private')) cacheControlSummary = 'private';
  else if (ccRaw.includes('public')) cacheControlSummary = 'public';
  else if (!ccRaw) cacheControlSummary = undefined;

  const infraHeaderPresent = INFRA_HEADER_KEYS.some((k) => typeof headers[k] === 'string' && headers[k].trim().length > 0);
  const linkTargets = parseLinkTargets(headers.link, url);

  return {
    url,
    mimeType: headers['content-type'],
    contentDispositionFilename: parseContentDispositionFilename(headers['content-disposition']),
    contentLengthBucket: parseSizeBucketFromHeaders(headers),
    etagValidatorShape: etag.shape,
    etagDigest: etag.digest,
    cacheControlSummary,
    ...(linkTargets.length > 0 ? { linkTargets } : {}),
    infraHeaderPresent,
    statusCode,
  };
}

/** Pure observed-only rendition parser: never constructs or fetches unobserved sibling URLs. */
export function parseObservedRenditionClues(sanitizedUrl: string): ObservedRenditionClue | null {
  if (!sanitizedUrl || sanitizedUrl === 'blob:[opaque]') return null;
  try {
    const u = new URL(sanitizedUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    const lastSlash = u.pathname.lastIndexOf('/');
    const collectionPrefix = lastSlash > 0 ? u.pathname.slice(0, lastSlash) : '/';
    const seg = u.pathname.slice(lastSlash + 1);
    const dot = seg.lastIndexOf('.');
    const rawStem = dot > 0 ? seg.slice(0, dot) : seg;
    const ext = dot > 0 && dot < seg.length - 1 ? seg.slice(dot + 1).toLowerCase() : '';
    const tokenMatch = RENDITION_TOKEN_RE.exec(rawStem);
    const matchedToken = (tokenMatch?.[1] ?? tokenMatch?.[2])?.toLowerCase();
    const stem = rawStem.replace(RENDITION_STEM_SUFFIX_RE, '').toLowerCase();

    let tokenClass: RenditionTokenClass = 'none';
    if (matchedToken !== undefined) {
      if (['thumb', 'thumbnail', 'preview', 'cover', 'poster'].includes(matchedToken)) tokenClass = 'thumbnail';
      else if (['original', 'orig', 'master', 'full'].includes(matchedToken)) tokenClass = 'original-or-master';
      else if (['small', 'sm', 'medium', 'med', 'large', 'lg', 'xl'].includes(matchedToken) || /^\d+x\d+$|^\d+w$|^w\d+$/.test(matchedToken)) tokenClass = 'size-variant';
      else if (/^[1-4]x$/.test(matchedToken)) tokenClass = 'density';
      else if (/^\d{3,4}p$/.test(matchedToken)) tokenClass = 'rendition-tier';
    }

    return {
      origin: u.origin.toLowerCase(),
      collectionPrefix: collectionPrefix.toLowerCase(),
      stem,
      ext,
      tokenClass,
      ...(matchedToken !== undefined ? { tokenValue: matchedToken } : {}),
    };
  } catch {
    return null;
  }
}

function isMediaPrimaryClass(cls: string): boolean {
  return cls === 'video' || cls === 'audio' || cls === 'manifest' || cls === 'pdf' || cls === 'office' || cls === 'image';
}

export interface MediaCorrelationEntry {
  lead: Lead;
  obs: MediaObservationMetadata;
  groupId?: string | undefined;
  relationHint?: string | undefined;
  etagDigest?: string | undefined;
}

/**
 * Correlates sidecars with primary observed resources using strict evidence rules (§6):
 * 1. Explicit observed reference / Same media element group (`strong`)
 * 2. Exact opaque ID match (`moderate`, not merged blindly)
 * 3. Weak rendition stem similarity (`weak`, NEVER fabricates unobserved URLs)
 * 4. Opaque `blob:` entries are NEVER correlated with manifests/fetches (`none`)
 */
export function correlateMediaObservations(entries: MediaCorrelationEntry[]): void {
  // Group by explicit DOM groupId first (excluding opaque blobs)
  const byGroup = new Map<string, MediaCorrelationEntry[]>();
  for (const entry of entries) {
    if (entry.obs.sanitizedUrl === 'blob:[opaque]') continue;
    if (entry.groupId !== undefined && entry.groupId.length > 0) {
      const list = byGroup.get(entry.groupId) ?? [];
      list.push(entry);
      byGroup.set(entry.groupId, list);
    }
  }

  for (const [, groupEntries] of byGroup) {
    if (groupEntries.length < 2) continue;
    const primary = groupEntries.find((e) =>
      e.obs.resourceClass === 'manifest' ||
      e.obs.resourceClass === 'video' ||
      e.obs.resourceClass === 'audio' ||
      e.obs.resourceClass === 'pdf' ||
      e.obs.resourceClass === 'office' ||
      e.relationHint === 'original' ||
      e.relationHint === 'download'
    ) ?? groupEntries[0];

    if (!primary) continue;

    for (const item of groupEntries) {
      if (item === primary) continue;
      const isStructuredSidecar = item.obs.observedVia === 'json-ld' || item.obs.observedVia === 'microdata';
      const hasDerivativeFieldPair =
        (item.relationHint === 'thumbnail' || item.relationHint === 'poster' || item.relationHint === 'preview' || item.relationHint === 'track') &&
        (primary.relationHint === 'original' || primary.relationHint === 'download' || primary.relationHint === 'source' || isMediaPrimaryClass(String(primary.obs.resourceClass)));
      const hasPrimaryFieldPair =
        (primary.relationHint === 'thumbnail' || primary.relationHint === 'poster' || primary.relationHint === 'preview' || primary.relationHint === 'track') &&
        (item.relationHint === 'original' || item.relationHint === 'download' || item.relationHint === 'source');

      let relType: MediaRelationType;
      let relStrength: MediaRelationStrength;
      if (hasDerivativeFieldPair || hasPrimaryFieldPair) {
        const hasExplicitRole =
          isStructuredSidecar ||
          item.relationHint === 'original' ||
          item.relationHint === 'download' ||
          primary.relationHint === 'original' ||
          primary.relationHint === 'download';
        relType = hasExplicitRole ? 'explicit-reference' : 'same-media-element';
        relStrength = 'strong';
      } else if (!isStructuredSidecar) {
        relType = 'same-media-element';
        relStrength = 'strong';
      } else {
        // Mere co-occurrence in the same JSON-LD/Microdata script without a paired field role remains weak context only.
        relType = 'same-page-context';
        relStrength = 'weak';
      }

      attachRelation(item.lead, item.obs, relType, relStrength, primary.obs.sanitizedUrl, item.groupId);
      if (primary.obs.relationType === undefined) {
        attachRelation(primary.lead, primary.obs, relType, relStrength, item.obs.sanitizedUrl, item.groupId);
      }
    }
  }

  // Secondary weak rendition-stem pass within same origin + collection directory + compatible class/extension
  // (excluding already strongly correlated items & opaque blobs)
  const byCollectionStem = new Map<string, Array<{ entry: MediaCorrelationEntry; clue: ObservedRenditionClue }>>();
  for (const entry of entries) {
    if (entry.obs.sanitizedUrl === 'blob:[opaque]') continue;
    if (entry.obs.relationType !== undefined) continue;
    const clue = parseObservedRenditionClues(entry.obs.sanitizedUrl);
    if (!clue || clue.stem.length < 4 || clue.stem === '[redacted]') continue;
    const resClass = String(entry.obs.resourceClass ?? 'unknown');
    if (resClass === 'unknown' || clue.ext.length === 0) continue;
    const key = `${clue.origin}|${clue.collectionPrefix}|${clue.stem}|${resClass}|${clue.ext}`;
    const list = byCollectionStem.get(key) ?? [];
    list.push({ entry, clue });
    byCollectionStem.set(key, list);
  }

  for (const [, stemGroup] of byCollectionStem) {
    if (stemGroup.length < 2) continue;
    // Require at least one explicit rendition/derivative token role (never match plain same-stem unrelated files)
    const hasRenditionRole = stemGroup.some((g) => g.clue.tokenClass !== 'none');
    if (!hasRenditionRole) continue;

    // Ambiguous originals guard: if >1 distinct explicit original/master candidates exist, do not guess between them
    const explicitOriginals = stemGroup.filter((g) => g.clue.tokenClass === 'original-or-master');
    if (explicitOriginals.length > 1) continue;

    const primaryItem =
      explicitOriginals[0] ??
      stemGroup.find((g) => g.clue.tokenClass === 'none' && isMediaPrimaryClass(String(g.entry.obs.resourceClass)) && g.entry.obs.isBareImage !== true) ??
      stemGroup.find((g) => g.clue.tokenClass !== 'thumbnail' && g.entry.obs.isBareImage !== true);
    if (!primaryItem) continue;

    for (const item of stemGroup) {
      if (item === primaryItem || item.entry.obs.sanitizedUrl === primaryItem.entry.obs.sanitizedUrl) continue;
      if (item.clue.tokenClass === 'none' && primaryItem.clue.tokenClass === 'none') continue;
      attachRelation(item.entry.lead, item.entry.obs, 'weak-rendition-name', 'weak', primaryItem.entry.obs.sanitizedUrl);
    }
  }

  // Annotate lone thumbnail/preview renditions where no original asset was observed (never synthesize sibling URLs)
  for (const entry of entries) {
    if (entry.obs.sanitizedUrl === 'blob:[opaque]' || entry.obs.relationType !== undefined) continue;
    const clue = parseObservedRenditionClues(entry.obs.sanitizedUrl);
    if (clue?.tokenClass === 'thumbnail') {
      if (!entry.lead.tags.includes('original-not-observed')) {
        entry.lead.tags = [...entry.lead.tags, 'original-not-observed'].slice(0, 20);
      }
      if (!entry.lead.needs.some((n) => n.toLowerCase().includes('original not observed'))) {
        entry.lead.needs = [...entry.lead.needs, 'original not observed; verify whether a restricted master asset exists without guessing URLs'];
      }
    }
  }

  // Same-origin ETag validator equality note (weak validator match only, never proof of identical bytes or original)
  const byOriginEtag = new Map<string, MediaCorrelationEntry[]>();
  for (const entry of entries) {
    if (entry.etagDigest === undefined || entry.etagDigest.length === 0 || entry.obs.sanitizedUrl === 'blob:[opaque]') continue;
    let origin: string;
    try {
      origin = new URL(entry.obs.sanitizedUrl).origin.toLowerCase();
    } catch {
      continue;
    }
    const key = `${origin}|${entry.etagDigest}`;
    const list = byOriginEtag.get(key) ?? [];
    list.push(entry);
    byOriginEtag.set(key, list);
  }
  for (const [, matched] of byOriginEtag) {
    if (matched.length < 2) continue;
    for (const item of matched) {
      if (!item.lead.tags.includes('shared-etag-shape')) {
        item.lead.tags = [...item.lead.tags, 'shared-etag-shape'].slice(0, 20);
      }
      if (item.obs.relationType === undefined) {
        const peer = matched.find((m) => m.obs.sanitizedUrl !== item.obs.sanitizedUrl);
        if (peer) {
          attachRelation(
            item.lead,
            item.obs,
            'exact-observed-id',
            'weak',
            peer.obs.sanitizedUrl,
            undefined,
            `Same-origin validator match (weak ETag clue; not proof of identical bytes or original) with ${maskLocation(peer.obs.sanitizedUrl)}`,
          );
        }
      }
    }
  }
}

function attachRelation(
  lead: Lead,
  obs: MediaObservationMetadata,
  relationType: MediaRelationType,
  relationStrength: MediaRelationStrength,
  relatedSanitizedUrl: string,
  groupId?: string,
  contextOverride?: string,
): void {
  obs.relationType = relationType;
  obs.relationStrength = relationStrength;
  obs.relatedSanitizedUrl = relatedSanitizedUrl;
  if (groupId !== undefined) obs.relationGroupId = groupId;
  if (obs.evidenceStage === 'observed' || obs.evidenceStage === 'classified') {
    obs.evidenceStage = 'correlated';
  }
  if (!obs.evidenceStates.includes('relationship-inferred')) {
    obs.evidenceStates = [...obs.evidenceStates, 'relationship-inferred'];
  }
  const withoutMissingOrig = lead.tags.filter((t) => t !== 'original-not-observed');
  if (!withoutMissingOrig.includes('sidecar-correlated')) {
    lead.tags = [...withoutMissingOrig, 'sidecar-correlated'].slice(0, 20);
  } else {
    lead.tags = withoutMissingOrig;
  }
  lead.evidence = {
    ...lead.evidence,
    context: contextOverride ?? `Correlated (${relationType}, ${relationStrength}) with ${maskLocation(relatedSanitizedUrl)}`,
    preview: lead.evidence.preview.length > 0 ? lead.evidence.preview : maskSecret(obs.sanitizedUrl),
  };
}
