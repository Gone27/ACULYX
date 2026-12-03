/**
 * Pure deterministic sidecar-to-primary correlation and response-header clue extraction (§6 & §16.11).
 *
 * Security & network boundary: MUST NOT import or call fetch, XHR, WebSocket, or browser extension APIs.
 * Never constructs guessed "original" URLs or correlates blob: tokens across manifests.
 */

import { sha256Hex, maskLocation, maskSecret } from '../sieve/mask';
import type { Lead } from '../types';
import type {
  MediaObservationMetadata,
  MediaResponseMetadataHint,
  MediaRelationType,
  MediaRelationStrength,
} from '../media-contracts';

const CONTENT_DISPOSITION_FILENAME_STAR_RE = /(?:^|;)\s*filename\*\s*=\s*(?:utf-8''|iso-8859-1'')?([^;\s]+)/i;
const CONTENT_DISPOSITION_FILENAME_RE = /(?:^|;)\s*filename\s*=\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|([^;\s]*))/i;
const RENDITION_STEM_SUFFIX_RE = /(?:[-_](?:thumb|thumbnail|small|medium|large|preview|original|master|full|cover|poster|\d+x\d+)|@\d+x)$/i;
const INFRA_HEADER_KEYS = ['via', 'x-cache', 'x-served-by', 'x-amz-cf-id', 'x-origin', 'x-backend'] as const;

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

/** Extract coarse Content-Length / Content-Range bytes without retaining response bodies. */
export function parseSizeBucketFromHeaders(headers: Record<string, string>): MediaResponseMetadataHint['contentLengthBucket'] {
  const range = headers['content-range'];
  if (typeof range === 'string') {
    const slashIdx = range.lastIndexOf('/');
    if (slashIdx !== -1) {
      const totalStr = range.slice(slashIdx + 1).trim();
      if (/^\d+$/.test(totalStr)) {
        return bucketByteLength(Number.parseInt(totalStr, 10));
      }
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

/** Parse preload/prefetch/canonical targets from a bounded Link header (§16.11). */
export function parseLinkTargets(rawLink: string | undefined): string[] {
  if (typeof rawLink !== 'string' || rawLink.length === 0 || rawLink.length > 2048) return [];
  const targets: string[] = [];
  const parts = rawLink.split(',').slice(0, 16);
  for (const part of parts) {
    const match = /<([^>\s]{1,1024})>/.exec(part);
    if (match?.[1] !== undefined && match[1].length > 0) targets.push(match[1]);
  }
  return targets;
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
  const linkTargets = parseLinkTargets(headers.link);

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

function normalizedBasenameStem(path: string): string {
  const seg = path.slice(path.lastIndexOf('/') + 1);
  const dot = seg.lastIndexOf('.');
  const stem = dot > 0 ? seg.slice(0, dot) : seg;
  return stem.replace(RENDITION_STEM_SUFFIX_RE, '').toLowerCase();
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
      const isExplicit =
        item.obs.observedVia === 'json-ld' ||
        item.obs.observedVia === 'microdata' ||
        item.relationHint === 'original' ||
        item.relationHint === 'download' ||
        primary.relationHint === 'original' ||
        primary.relationHint === 'download';
      const relType: MediaRelationType = isExplicit ? 'explicit-reference' : 'same-media-element';
      const relStrength: MediaRelationStrength = 'strong';

      attachRelation(item.lead, item.obs, relType, relStrength, primary.obs.sanitizedUrl, item.groupId);
      if (primary.obs.relationType === undefined) {
        attachRelation(primary.lead, primary.obs, relType, relStrength, item.obs.sanitizedUrl, item.groupId);
      }
    }
  }

  // Secondary weak rendition-stem pass within same origin (excluding already strongly correlated items & blobs)
  const byOriginStem = new Map<string, MediaCorrelationEntry[]>();
  for (const entry of entries) {
    if (entry.obs.sanitizedUrl === 'blob:[opaque]') continue;
    if (entry.obs.relationType !== undefined) continue;
    try {
      const u = new URL(entry.obs.sanitizedUrl);
      const stem = normalizedBasenameStem(u.pathname);
      if (stem.length < 4 || stem === '[redacted]') continue;
      const key = `${u.origin}|${stem}`;
      const list = byOriginStem.get(key) ?? [];
      list.push(entry);
      byOriginStem.set(key, list);
    } catch {
      // skip invalid
    }
  }

  for (const [, stemGroup] of byOriginStem) {
    if (stemGroup.length < 2) continue;
    const primary = stemGroup.find((e) => isMediaPrimaryClass(String(e.obs.resourceClass)) && e.obs.isBareImage !== true) ?? stemGroup[0];
    if (!primary) continue;
    for (const item of stemGroup) {
      if (item === primary || item.obs.sanitizedUrl === primary.obs.sanitizedUrl) continue;
      attachRelation(item.lead, item.obs, 'weak-rendition-name', 'weak', primary.obs.sanitizedUrl);
    }
  }

  // ETag validator equality note inside same origin (informational clue only, never proof of identical bytes)
  const byEtag = new Map<string, MediaCorrelationEntry[]>();
  for (const entry of entries) {
    if (entry.etagDigest === undefined || entry.etagDigest.length === 0 || entry.obs.sanitizedUrl === 'blob:[opaque]') continue;
    const list = byEtag.get(entry.etagDigest) ?? [];
    list.push(entry);
    byEtag.set(entry.etagDigest, list);
  }
  for (const [, matched] of byEtag) {
    if (matched.length < 2) continue;
    for (const item of matched) {
      if (!item.lead.tags.includes('shared-etag-shape')) {
        item.lead.tags = [...item.lead.tags, 'shared-etag-shape'].slice(0, 20);
      }
      if (item.obs.relationType === undefined) {
        const peer = matched.find((m) => m.obs.sanitizedUrl !== item.obs.sanitizedUrl);
        if (peer) {
          attachRelation(item.lead, item.obs, 'exact-observed-id', 'moderate', peer.obs.sanitizedUrl);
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
  if (!lead.tags.includes('sidecar-correlated')) {
    lead.tags = [...lead.tags, 'sidecar-correlated'].slice(0, 20);
  }
  // Never upgrade tier past observed/strong into confirmed verdict; upgrade weak/whisper to strong only for explicit strong correlations
  if (relationStrength === 'strong' && (lead.tier === 'weak' || lead.tier === 'whisper')) {
    lead.tier = 'strong';
  }
  lead.evidence = {
    ...lead.evidence,
    context: `Correlated (${relationType}, ${relationStrength}) with ${maskLocation(relatedSanitizedUrl)}`,
    preview: lead.evidence.preview.length > 0 ? lead.evidence.preview : maskSecret(obs.sanitizedUrl),
  };
}
