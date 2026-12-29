/**
 * Pure deterministic media & document classifier, canonicalizer, and quota selector.
 *
 * Security & network boundary: MUST NOT import or call fetch, XMLHttpRequest, WebSocket,
 * chrome/browser extension APIs, or storage APIs. Operates strictly on bounded inputs.
 */

import { sha256Hex } from '../sieve/mask';
import { redactUrlPath } from '../../rules/utils';
import { redactAllSecrets } from '../../shared/reporting/report-builder';
import {
  MEDIA_SPEC_VERSION,
  MEDIA_LIMITS,
  MEDIA_HOSTED_DOC_HOSTS,
  MEDIA_SENSITIVE_QUERY_KEYS,
  MEDIA_REPRESENTATION_FLAGS,
  type MediaResourceClass,
  type MediaQuotaBucket,
  type MediaSignedUrlFamily,
  type MediaRuleMatch,
  type MediaObservationMetadata,
  type MediaOverflowSummary,
  type RawDomResourceCandidate,
  type MediaResponseMetadataHint,
} from '../media-contracts';
import type { Lead } from '../types';

const PDF_MIME_EXACT = new Set(['application/pdf']);
const PDF_MIME_LEGACY = new Set(['application/x-pdf']);
const HLS_MIMES = new Set([
  'application/vnd.apple.mpegurl',
  'application/x-mpegurl',
  'audio/mpegurl',
  'audio/x-mpegurl',
]);
const DASH_MIMES = new Set(['application/dash+xml']);

const OFFICE_MIME_TO_SUBTYPE: Readonly<Record<string, string>> = {
  'application/msword': 'doc',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': 'docx',
  'application/vnd.ms-word.document.macroenabled.12': 'docm',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.template': 'dotx',
  'application/vnd.ms-word.template.macroenabled.12': 'dotm',
  'application/vnd.ms-excel': 'xls',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': 'xlsx',
  'application/vnd.ms-excel.sheet.macroenabled.12': 'xlsm',
  'application/vnd.ms-excel.sheet.binary.macroenabled.12': 'xlsb',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.template': 'xltx',
  'application/vnd.ms-powerpoint': 'ppt',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation': 'pptx',
  'application/vnd.ms-powerpoint.presentation.macroenabled.12': 'pptm',
  'application/vnd.openxmlformats-officedocument.presentationml.slideshow': 'ppsx',
  'application/vnd.openxmlformats-officedocument.presentationml.template': 'potx',
  'application/vnd.oasis.opendocument.text': 'odt',
  'application/vnd.oasis.opendocument.text-template': 'ott',
  'application/vnd.oasis.opendocument.spreadsheet': 'ods',
  'application/vnd.oasis.opendocument.spreadsheet-template': 'ots',
  'application/vnd.oasis.opendocument.presentation': 'odp',
  'application/vnd.oasis.opendocument.presentation-template': 'otp',
  'application/rtf': 'rtf',
  'text/rtf': 'rtf',
  'text/csv': 'csv',
  'application/csv': 'csv',
};

const AUDIO_MIMES = new Set([
  'audio/mpeg',
  'audio/mp3',
  'audio/mp4',
  'audio/wav',
  'audio/x-wav',
  'audio/ogg',
  'audio/webm',
  'audio/aac',
  'audio/flac',
]);

const VIDEO_MIMES = new Set([
  'video/mp4',
  'video/webm',
  'video/quicktime',
  'video/ogg',
  'video/x-msvideo',
  'video/x-matroska',
]);

const IMAGE_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/gif',
  'image/webp',
  'image/svg+xml',
  'image/avif',
  'image/x-icon',
  'image/vnd.microsoft.icon',
]);

const SIDECAR_MIMES = new Set([
  'text/vtt',
  'application/x-subrip',
  'application/ttml+xml',
  'application/xml',
  'text/xml',
]);

const ARCHIVE_MIMES = new Set([
  'application/zip',
  'application/x-zip-compressed',
  'application/gzip',
  'application/x-gzip',
  'application/x-tar',
  'application/x-7z-compressed',
  'application/x-bzip2',
  'application/sql',
]);

const IMAGE_EXTS = new Set(['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'avif', 'ico']);
const AUDIO_EXTS = new Set(['mp3', 'wav', 'ogg', 'm4a', 'aac', 'flac', 'opus']);
const VIDEO_EXTS = new Set(['mp4', 'webm', 'mov', 'm4v', 'mkv', 'avi']);
const OFFICE_EXTS = new Set([
  'doc', 'docx', 'docm', 'dot', 'dotx', 'dotm',
  'xls', 'xlsx', 'xlsm', 'xlsb', 'xlt', 'xltx',
  'ppt', 'pptx', 'pptm', 'pps', 'ppsx', 'pot', 'potx',
  'odt', 'ott', 'ods', 'ots', 'odp', 'otp', 'rtf', 'csv',
]);
const SIDECAR_EXTS = new Set(['vtt', 'srt', 'ttml', 'dfxp']);
const ARCHIVE_EXTS = new Set(['zip', 'tar', 'gz', 'tgz', '7z', 'bz2', 'bak', 'sql']);
const CONFIG_LOG_EXTS = new Set(['env', 'log']);
const DOTENV_FILENAME_RE = /^\.env(?:\.[a-z0-9_-]{1,32})?$/i;

const SENSITIVE_NAME_HINT_RE = /(?:invoice|payroll|salary|medical|patient|confidential|private|contract|agreement|passport|ssn|tax|statement|audit|internal|secret|draft|backup|dump)/i;
const UUID_SEGMENT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX_SEGMENT_RE = /^[0-9a-f]{32,}$/i;
const BASE64URL_TOKEN_SEGMENT_RE = /^[A-Za-z0-9_-]{32,}$/;
const LISTING_QUERY_KEYS = new Set(['list-type', 'prefix', 'delimiter', 'continuation-token', 'marker']);

export interface SanitizedMediaUrlResult {
  valid: boolean;
  isOpaqueBlob: boolean;
  origin: string;
  sanitizedPath: string;
  sanitizedUrl: string;
  identity: string;
  variantHash: string;
  decodedBasename: string;
  hadQuery: boolean;
  sensitiveQueryKeyPresent: boolean;
  queryRedacted: boolean;
  signedUrlFamily: MediaSignedUrlFamily;
  representationFlags: string[];
  listingQueryClue: boolean;
  expiryBucket: 'none' | 'short' | 'medium' | 'long' | 'unknown';
  hostedService: boolean;
}

export interface ClassifiedMediaCandidate {
  sanitized: SanitizedMediaUrlResult;
  resourceClass: MediaResourceClass;
  quotaBucket: MediaQuotaBucket;
  suffixClass?: string | undefined;
  normalizedMime?: string | undefined;
  mimeClass?: MediaResourceClass | undefined;
  legacyMimeAlias?: boolean | undefined;
  classificationConflict: boolean;
  classificationSource: 'mime' | 'suffix' | 'hosted-route' | 'element' | 'unknown';
  isBareImage: boolean;
  hasSensitiveContextClue: boolean;
  dispositionFilename?: string | undefined;
  dispositionMismatch?: boolean | undefined;
  basenameMismatch?: boolean | undefined;
  hasSuffixOrHostedClassification?: boolean | undefined;
  hasMimeClassification?: boolean | undefined;
}

/** Normalize Media MIME type cleanly (strip parameters after `;`, trim, lowercase). */
export function normalizeMediaMime(rawMime: string | undefined): string | undefined {
  if (typeof rawMime !== 'string') return undefined;
  const semi = rawMime.indexOf(';');
  const core = (semi === -1 ? rawMime : rawMime.slice(0, semi)).trim().toLowerCase();
  if (core.length === 0 || core.length > MEDIA_LIMITS.maxMimeLen || !core.includes('/')) return undefined;
  return core;
}

export function classifyMimeType(mime: string): {
  resourceClass?: MediaResourceClass;
  legacyAlias?: boolean;
  isGenericBinary?: boolean;
} {
  if (PDF_MIME_EXACT.has(mime)) return { resourceClass: 'pdf' };
  if (PDF_MIME_LEGACY.has(mime)) return { resourceClass: 'pdf', legacyAlias: true };
  if (HLS_MIMES.has(mime) || DASH_MIMES.has(mime)) return { resourceClass: 'manifest' };
  if (mime in OFFICE_MIME_TO_SUBTYPE) return { resourceClass: 'office' };
  if (AUDIO_MIMES.has(mime)) return { resourceClass: 'audio' };
  if (VIDEO_MIMES.has(mime)) return { resourceClass: 'video' };
  if (IMAGE_MIMES.has(mime)) return { resourceClass: 'image' };
  if (SIDECAR_MIMES.has(mime)) return { resourceClass: 'sidecar' };
  if (ARCHIVE_MIMES.has(mime)) {
    // application/zip alone stays generic archive, never auto-promoted to OOXML
    return { resourceClass: 'archive' };
  }
  if (mime === 'application/octet-stream') {
    return { isGenericBinary: true };
  }
  return {};
}

/** Single-pass safe URI component decoding for the final filename segment ONLY (§16.1/16.8). */
function safeDecodeSingleSegment(segment: string): string {
  if (!segment) return '';
  // Intentionally decodes once only (never recursive); unresolved double-encoded dots/slashes
  // fail suffix validation cleanly, and malformed percent encodings fail closed.
  try {
    return decodeURIComponent(segment);
  } catch {
    return '';
  }
}

function classifyExtension(ext: string): MediaResourceClass | undefined {
  const lc = ext.toLowerCase();
  if (lc === 'm3u8' || lc === 'mpd') return 'manifest';
  if (lc === 'pdf') return 'pdf';
  if (OFFICE_EXTS.has(lc)) return 'office';
  if (AUDIO_EXTS.has(lc)) return 'audio';
  if (VIDEO_EXTS.has(lc)) return 'video';
  if (IMAGE_EXTS.has(lc)) return 'image';
  if (SIDECAR_EXTS.has(lc)) return 'sidecar';
  if (ARCHIVE_EXTS.has(lc)) return 'archive';
  if (CONFIG_LOG_EXTS.has(lc)) return 'config';
  return undefined;
}

export function extractSuffixFromFilename(filename: string): {
  ext?: string;
  resourceClass?: MediaResourceClass;
} {
  if (!filename || filename.length > 512) return {};
  const trimmed = filename.trim();
  // Reject control characters / NUL bytes (e.g. %00 spoofing) as well as trailing dots.
  if (trimmed.includes('\0') || /[\x00-\x1f]/.test(trimmed)) return {};
  if (trimmed.endsWith('.')) return {};
  // Explicit allowlisted dotenv filenames (.env, .env.production, etc.) before rejecting arbitrary dotfiles.
  if (DOTENV_FILENAME_RE.test(trimmed)) {
    return { ext: 'env', resourceClass: 'config' };
  }
  if (trimmed.startsWith('.')) return {};
  const dotIdx = trimmed.lastIndexOf('.');
  if (dotIdx <= 0 || dotIdx === trimmed.length - 1) return {};
  const ext = trimmed.slice(dotIdx + 1).toLowerCase();
  if (!/^[a-z0-9]{2,8}$/.test(ext)) return {};
  const resourceClass = classifyExtension(ext);
  return resourceClass !== undefined ? { ext, resourceClass } : { ext };
}

function looksHighEntropyTokenSegment(seg: string): boolean {
  if (UUID_SEGMENT_RE.test(seg)) return true;
  if (HEX_SEGMENT_RE.test(seg)) return true;
  if (BASE64URL_TOKEN_SEGMENT_RE.test(seg) && /[A-Za-z]/.test(seg) && /[0-9]/.test(seg)) {
    return true;
  }
  return false;
}

function sanitizeUrlPath(pathname: string): string {
  const pathRedacted = redactUrlPath(pathname);
  const segments = pathRedacted.split('/');
  const clean = segments.map((seg) => {
    if (!seg) return '';
    if (looksHighEntropyTokenSegment(seg)) return '[redacted]';
    const dotIdx = seg.lastIndexOf('.');
    if (dotIdx > 0) {
      const stem = seg.slice(0, dotIdx);
      const ext = seg.slice(dotIdx);
      if (looksHighEntropyTokenSegment(stem)) return `[redacted]${ext}`;
    }
    return redactAllSecrets(seg);
  });
  return clean.join('/') || '/';
}

function isHostedDocumentUrl(parsed: URL): boolean {
  const host = parsed.hostname.toLowerCase();
  if (!MEDIA_HOSTED_DOC_HOSTS.has(host)) return false;
  const p = parsed.pathname;
  return (
    p.startsWith('/document/') ||
    p.startsWith('/spreadsheets/') ||
    p.startsWith('/presentation/') ||
    p.startsWith('/file/d/') ||
    p.startsWith('/personal/') ||
    p.includes('/_layouts/')
  );
}

function inspectQueryClues(searchParams: URLSearchParams): {
  hadQuery: boolean;
  sensitiveQueryKeyPresent: boolean;
  signedUrlFamily: MediaSignedUrlFamily;
  representationFlags: string[];
  listingQueryClue: boolean;
  expiryBucket: 'none' | 'short' | 'medium' | 'long' | 'unknown';
  nonSecretVariantInput: string;
} {
  let keyCount = 0;
  let sensitive = false;
  let listingQueryClue = false;
  const repFlags: string[] = [];
  const queryKeyNames: string[] = [];

  let hasAmzSig = false;
  let hasGoogSig = false;
  let hasCfKeyPair = false;
  let hasCfSigOrPolicy = false;
  let hasAzureSv = false;
  let hasAzureSig = false;
  let rawExpiresValue: string | undefined;

  for (const [rawK, rawV] of searchParams.entries()) {
    keyCount += 1;
    if (keyCount > 64) break;
    const k = rawK.toLowerCase();
    queryKeyNames.push(k);
    const v = rawV.trim();

    if (k.startsWith('x-amz-')) {
      sensitive = true;
      if (k === 'x-amz-signature' || k === 'x-amz-credential' || k === 'x-amz-security-token') {
        hasAmzSig = true;
      }
      if (k === 'x-amz-expires') rawExpiresValue = v;
    } else if (k.startsWith('x-goog-')) {
      sensitive = true;
      if (k === 'x-goog-signature' || k === 'x-goog-credential') hasGoogSig = true;
      if (k === 'x-goog-expires') rawExpiresValue = v;
    } else if (MEDIA_SENSITIVE_QUERY_KEYS.has(k)) {
      sensitive = true;
      if (k === 'googleaccessid') hasGoogSig = true;
      if (k === 'key-pair-id') hasCfKeyPair = true;
      if (k === 'policy' || k === 'signature') hasCfSigOrPolicy = true;
      if (k === 'sv' || k === 'se' || k === 'sp' || k === 'sr' || k === 'ssig') hasAzureSv = true;
      if (k === 'sig') hasAzureSig = true;
      if (k === 'expires' || k === 'expiry') rawExpiresValue = v;
    }

    if (LISTING_QUERY_KEYS.has(k)) listingQueryClue = true;

    const vl = v.toLowerCase();
    const kv = `${k}=${vl}`;
    if (MEDIA_REPRESENTATION_FLAGS.has(kv)) {
      repFlags.push(kv);
    } else if (
      k === 'format' &&
      (vl === 'pdf' || vl === 'docx' || vl === 'zip' || vl === 'mp4' || vl === 'm3u8' || vl === 'mpd' || vl === 'xlsx' || vl === 'csv')
    ) {
      repFlags.push(`format=${vl}`);
    } else if ((k === 'w' || k === 'h' || k === 'width' || k === 'height') && /^\d{1,5}$/.test(v)) {
      const dim = Number.parseInt(v, 10);
      if (dim >= 1200) repFlags.push(`${k}>=1200`);
    } else if ((k === 'q' || k === 'quality') && /^\d{1,3}$/.test(v)) {
      const q = Number.parseInt(v, 10);
      if (q >= 85 && q <= 100) repFlags.push('quality>=85');
    }
  }

  let signedUrlFamily: MediaSignedUrlFamily = 'none';
  if (hasAmzSig) signedUrlFamily = 'aws-sigv4';
  else if (hasGoogSig) signedUrlFamily = 'gcp-signed';
  else if (hasCfKeyPair && hasCfSigOrPolicy) signedUrlFamily = 'cloudfront';
  else if (hasAzureSv && hasAzureSig) signedUrlFamily = 'azure-sas';
  else if (sensitive) signedUrlFamily = 'generic-token';

  let expiryBucket: 'none' | 'short' | 'medium' | 'long' | 'unknown' = 'none';
  if (rawExpiresValue !== undefined) {
    if (/^\d+$/.test(rawExpiresValue)) {
      const n = Number.parseInt(rawExpiresValue, 10);
      // Treat small values as TTL seconds (e.g. X-Amz-Expires=3600); large values (>1e9) as epoch seconds
      const ttlSec = n > 1_000_000_000 ? n - Math.floor(Date.now() / 1000) : n;
      if (!Number.isFinite(ttlSec) || ttlSec < 0) expiryBucket = 'unknown';
      else if (ttlSec <= 3600) expiryBucket = 'short';
      else if (ttlSec <= 7 * 86400) expiryBucket = 'medium';
      else expiryBucket = 'long';
    } else {
      expiryBucket = 'unknown';
    }
  }

  const dedupFlags = [...new Set(repFlags)].slice(0, 8);
  const nonSecretVariantInput = `${[...new Set(queryKeyNames)].sort().join(',')}|${signedUrlFamily}|${expiryBucket}|${dedupFlags.join(',')}`;

  return {
    hadQuery: keyCount > 0,
    sensitiveQueryKeyPresent: sensitive,
    signedUrlFamily,
    representationFlags: dedupFlags,
    listingQueryClue,
    expiryBucket,
    nonSecretVariantInput,
  };
}

/** Parses and redacts a raw transient URL candidate without keeping query strings, fragments, credentials, or raw tokens. */
export function sanitizeMediaCandidate(rawUrl: string): SanitizedMediaUrlResult | null {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || trimmed.length > MEDIA_LIMITS.maxUrlCodeUnits) return null;

  if (/^blob:/i.test(trimmed)) {
    return {
      valid: true,
      isOpaqueBlob: true,
      origin: 'blob://opaque',
      sanitizedPath: '/[opaque-blob]',
      sanitizedUrl: 'blob:[opaque]',
      identity: sha256Hex(`${MEDIA_SPEC_VERSION}|blob|[opaque-blob]`),
      variantHash: 'blob',
      decodedBasename: '',
      hadQuery: false,
      sensitiveQueryKeyPresent: false,
      queryRedacted: false,
      signedUrlFamily: 'none',
      representationFlags: [],
      listingQueryClue: false,
      expiryBucket: 'none',
      hostedService: false,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }

  // Strip credentials & fragment before touching anything else
  parsed.username = '';
  parsed.password = '';
  parsed.hash = '';

  const queryClues = inspectQueryClues(parsed.searchParams);
  parsed.search = '';

  const sanitizedPath = sanitizeUrlPath(parsed.pathname);
  const sanitizedUrl = `${parsed.origin}${sanitizedPath}`;

  const lastSlash = parsed.pathname.lastIndexOf('/');
  const rawLastSeg = lastSlash === -1 ? parsed.pathname : parsed.pathname.slice(lastSlash + 1);
  const decodedBasename = safeDecodeSingleSegment(rawLastSeg).slice(0, MEDIA_LIMITS.maxBasenameLen);

  return {
    valid: true,
    isOpaqueBlob: false,
    origin: parsed.origin,
    sanitizedPath,
    sanitizedUrl,
    identity: '', // filled once resourceClass is determined
    variantHash: sha256Hex(`${parsed.origin}${parsed.pathname}|${queryClues.nonSecretVariantInput}`).slice(0, 16),
    decodedBasename,
    hadQuery: queryClues.hadQuery,
    sensitiveQueryKeyPresent: queryClues.sensitiveQueryKeyPresent,
    queryRedacted: queryClues.hadQuery,
    signedUrlFamily: queryClues.signedUrlFamily,
    representationFlags: queryClues.representationFlags,
    listingQueryClue: queryClues.listingQueryClue,
    expiryBucket: queryClues.expiryBucket,
    hostedService: isHostedDocumentUrl(parsed),
  };
}

export function mapClassToQuotaBucket(resourceClass: string): MediaQuotaBucket {
  if (resourceClass === 'pdf' || resourceClass === 'office') return 'documents';
  if (resourceClass === 'manifest' || resourceClass === 'sidecar') return 'manifestsAndSidecars';
  if (resourceClass === 'audio' || resourceClass === 'video') return 'audioVideo';
  if (resourceClass === 'image') return 'images';
  return 'unknownOther';
}

export function classifyMediaCandidate(
  candidate: RawDomResourceCandidate,
  responseHint?: MediaResponseMetadataHint,
): ClassifiedMediaCandidate | null {
  const sanitized = sanitizeMediaCandidate(candidate.rawUrl);
  if (!sanitized) return null;
  if (
    candidate.expiryBucketHint !== undefined &&
    (sanitized.expiryBucket === 'unknown' || sanitized.expiryBucket === 'none')
  ) {
    sanitized.expiryBucket = candidate.expiryBucketHint;
  }

  const rawMime = responseHint?.mimeType ?? candidate.declaredMime;
  const normalizedMime = normalizeMediaMime(rawMime);
  const mimeResult = normalizedMime !== undefined ? classifyMimeType(normalizedMime) : {};

  // Check suffix from decoded basename (not query parameters!)
  const pathSuffix = sanitized.isOpaqueBlob
    ? {}
    : extractSuffixFromFilename(sanitized.decodedBasename);

  // Content-Disposition filename fallback when path lacks suffix (e.g. /download?id=1)
  const cdFilename = responseHint?.contentDispositionFilename;
  const cdSuffix = cdFilename !== undefined ? extractSuffixFromFilename(cdFilename) : {};
  const effectiveSuffix = pathSuffix.resourceClass !== undefined ? pathSuffix : cdSuffix;

  const dispositionMismatch = Boolean(
    pathSuffix.ext !== undefined &&
    cdSuffix.ext !== undefined &&
    pathSuffix.ext !== cdSuffix.ext,
  );

  let classificationConflict = false;
  if (
    mimeResult.resourceClass !== undefined &&
    effectiveSuffix.resourceClass !== undefined &&
    mimeResult.resourceClass !== effectiveSuffix.resourceClass
  ) {
    classificationConflict = true;
  }

  let resourceClass: MediaResourceClass = 'unknown';
  let classificationSource: ClassifiedMediaCandidate['classificationSource'] = 'unknown';

  if (classificationConflict) {
    // Conflict lowers confidence and stays uncertain/unknown unless explicit manifest/doc overrides clearly?
    // §4 & §16.5: MIME and path mismatch -> mark conflict and treat as 'unknown' rather than silent upgrade.
    resourceClass = 'unknown';
    classificationSource = 'mime';
  } else if (mimeResult.resourceClass !== undefined && mimeResult.isGenericBinary !== true) {
    resourceClass = mimeResult.resourceClass;
    classificationSource = 'mime';
  } else if (effectiveSuffix.resourceClass !== undefined) {
    resourceClass = effectiveSuffix.resourceClass;
    classificationSource = 'suffix';
  } else if (sanitized.hostedService) {
    resourceClass = 'office';
    classificationSource = 'hosted-route';
  } else if (
    candidate.relationHint === 'poster' ||
    candidate.relationHint === 'thumbnail' ||
    candidate.sourceName === 'og:image' ||
    candidate.sourceName === 'og:image:secure_url' ||
    candidate.sourceName === 'twitter:image' ||
    candidate.sourceName === 'img.src' ||
    candidate.sourceName === 'srcset' ||
    candidate.sourceName === 'svg:image'
  ) {
    resourceClass = 'image';
    classificationSource = 'element';
  } else if (candidate.relationHint === 'track' || candidate.relationHint === 'preview') {
    resourceClass = 'sidecar';
    classificationSource = 'element';
  } else if (candidate.sourceName === 'video.src' || candidate.sourceName === 'og:video') {
    resourceClass = 'video';
    classificationSource = 'element';
  } else if (candidate.sourceName === 'audio.src' || candidate.sourceName === 'og:audio') {
    resourceClass = 'audio';
    classificationSource = 'element';
  }

  sanitized.identity = sanitized.isOpaqueBlob
    ? sanitized.identity
    : sha256Hex(`${MEDIA_SPEC_VERSION}|${sanitized.origin.toLowerCase()}|${sanitized.sanitizedPath}|${resourceClass}`);

  const isBareImage =
    resourceClass === 'image' &&
    candidate.relationHint === undefined &&
    candidate.observedVia !== 'json-ld' &&
    candidate.sourceName !== 'data-original' &&
    candidate.sourceName !== 'data-full' &&
    candidate.sourceName !== 'data-master';

  const hasSensitiveContextClue =
    SENSITIVE_NAME_HINT_RE.test(sanitized.decodedBasename) ||
    SENSITIVE_NAME_HINT_RE.test(sanitized.sanitizedPath) ||
    (cdFilename !== undefined && SENSITIVE_NAME_HINT_RE.test(cdFilename)) ||
    sanitized.listingQueryClue ||
    sanitized.representationFlags.length > 0 ||
    sanitized.signedUrlFamily !== 'none';

  const basenameMismatch = Boolean(
    cdFilename !== undefined &&
    cdFilename.length > 0 &&
    sanitized.decodedBasename.length > 0 &&
    cdFilename.toLowerCase() !== sanitized.decodedBasename.toLowerCase(),
  );

  return {
    sanitized,
    resourceClass,
    quotaBucket: mapClassToQuotaBucket(resourceClass),
    suffixClass: effectiveSuffix.ext,
    normalizedMime,
    mimeClass: mimeResult.resourceClass,
    legacyMimeAlias: mimeResult.legacyAlias,
    classificationConflict,
    classificationSource,
    isBareImage,
    hasSensitiveContextClue,
    dispositionFilename: cdFilename,
    dispositionMismatch,
    basenameMismatch,
    hasSuffixOrHostedClassification: effectiveSuffix.resourceClass !== undefined || sanitized.hostedService,
    hasMimeClassification: mimeResult.resourceClass !== undefined && mimeResult.isGenericBinary !== true,
  };
}

const BUCKET_PRIORITY: Record<MediaQuotaBucket, number> = {
  documents: 5,
  manifestsAndSidecars: 4,
  audioVideo: 3,
  images: 2,
  unknownOther: 1,
};

function candidatePriorityRank(lead: Lead): number {
  const obs = lead.mediaObservation;
  const bucket = obs ? mapClassToQuotaBucket(String(obs.resourceClass)) : 'unknownOther';
  let score = (BUCKET_PRIORITY[bucket] ?? 1) * 100;
  if (obs?.relationStrength === 'strong') score += 30;
  else if (obs?.relationStrength === 'moderate') score += 20;
  if (obs?.observationKind === 'response-metadata') score += 15;
  if (obs?.hasSensitiveContextClue === true) score += 10;
  if (obs?.scopeStatus === 'in-scope') score += 5;
  return score;
}

/**
 * Deterministically selects up to `maxRetainedPerDocument` (500) leads enforcing
 * per-class quotas (150/125/100/75/50) independently of DOM order, tracking overflow counts.
 */
export function enforceMediaDocumentQuotas(
  leads: Lead[],
  rawObservedTotal: number,
  collectorDropped: number = 0,
): { retained: Lead[]; overflow: MediaOverflowSummary; countsByClass: Record<MediaQuotaBucket, number> } {
  const droppedByClass: Record<MediaQuotaBucket, number> = {
    documents: 0,
    manifestsAndSidecars: 0,
    audioVideo: 0,
    images: 0,
    unknownOther: 0,
  };
  const countsByClass: Record<MediaQuotaBucket, number> = {
    documents: 0,
    manifestsAndSidecars: 0,
    audioVideo: 0,
    images: 0,
    unknownOther: 0,
  };

  // Stable deterministic sort: highest priority first, tie-broken by identity + ruleId
  const sorted = [...leads].sort((a, b) => {
    const diff = candidatePriorityRank(b) - candidatePriorityRank(a);
    if (diff !== 0) return diff;
    const idA = a.mediaObservation?.identity ?? a.id;
    const idB = b.mediaObservation?.identity ?? b.id;
    return idA.localeCompare(idB);
  });

  const retained: Lead[] = [];
  for (const lead of sorted) {
    const bucket = mapClassToQuotaBucket(String(lead.resourceClass ?? 'unknown'));
    const limit = MEDIA_LIMITS.quotas[bucket];
    if (retained.length >= MEDIA_LIMITS.maxRetainedPerDocument || countsByClass[bucket] >= limit) {
      droppedByClass[bucket] += 1;
      continue;
    }
    countsByClass[bucket] += 1;
    retained.push(lead);
  }

  const droppedInSelection = Object.values(droppedByClass).reduce((sum, n) => sum + n, 0);
  const droppedTotal = droppedInSelection + Math.max(0, collectorDropped);

  return {
    retained,
    countsByClass,
    overflow: {
      rawObserved: rawObservedTotal,
      retainedTotal: retained.length,
      droppedTotal,
      droppedByClass,
      incomplete: droppedTotal > 0 || rawObservedTotal > MEDIA_LIMITS.maxRawPerDocument,
    },
  };
}

export interface MediaRuleEvaluation {
  primaryRuleId: string;
  potential: Lead['potential'];
  matchedRules: MediaRuleMatch[];
}

const RULE_PRIORITY_ORDER: readonly string[] = [
  'MEDIA-TOKEN-001',
  'MEDIA-QRY-004',
  'MEDIA-CONTEXT-001',
  'MEDIA-DATA-001',
  'MEDIA-CLASS-002',
  'MEDIA-CLASS-001',
  'MEDIA-OBS-001',
];

export function sortMatchedMediaRules(matches: readonly MediaRuleMatch[]): MediaRuleMatch[] {
  return [...matches].sort((a, b) => {
    const idxA = RULE_PRIORITY_ORDER.indexOf(a.ruleId);
    const idxB = RULE_PRIORITY_ORDER.indexOf(b.ruleId);
    const rankA = idxA === -1 ? RULE_PRIORITY_ORDER.length : idxA;
    const rankB = idxB === -1 ? RULE_PRIORITY_ORDER.length : idxB;
    if (rankA !== rankB) return rankA - rankB;
    return a.ruleId.localeCompare(b.ruleId);
  });
}

export function selectPrimaryRuleFromMatches(matches: readonly MediaRuleMatch[]): {
  primaryRuleId: string;
  potential: Lead['potential'];
  matchedRules: MediaRuleMatch[];
} {
  const ordered = sortMatchedMediaRules(matches);
  const primaryRuleId = ordered[0]?.ruleId ?? 'MEDIA-OBS-001';
  const hasActionableClue = ordered.some(
    (m) => m.ruleId === 'MEDIA-TOKEN-001' || m.ruleId === 'MEDIA-QRY-004' || m.ruleId === 'MEDIA-CONTEXT-001',
  );
  return {
    primaryRuleId,
    potential: hasActionableClue ? 'low' : 'info',
    matchedRules: ordered,
  };
}

/**
 * Evaluates all independent media classification/context/token rules without letting one
 * signal hide another. Emits deterministic rule metadata for a single deduplicated lead.
 */
export function evaluateMediaRules(classified: ClassifiedMediaCandidate): MediaRuleEvaluation {
  const matchedRules: MediaRuleMatch[] = [];

  if (classified.sanitized.signedUrlFamily !== 'none') {
    matchedRules.push({
      ruleId: 'MEDIA-TOKEN-001',
      category: 'token',
      detail: `Tokenized/signed query signature (${classified.sanitized.signedUrlFamily}); access not checked`,
    });
  }

  if (classified.sanitized.listingQueryClue) {
    matchedRules.push({
      ruleId: 'MEDIA-QRY-004',
      category: 'query',
      detail: 'Object-listing query parameter clue detected',
    });
  }

  const hasNameOrFlagContext =
    SENSITIVE_NAME_HINT_RE.test(classified.sanitized.decodedBasename) ||
    SENSITIVE_NAME_HINT_RE.test(classified.sanitized.sanitizedPath) ||
    (classified.dispositionFilename !== undefined && SENSITIVE_NAME_HINT_RE.test(classified.dispositionFilename)) ||
    classified.sanitized.representationFlags.length > 0;
  if (hasNameOrFlagContext) {
    matchedRules.push({
      ruleId: 'MEDIA-CONTEXT-001',
      category: 'context',
      detail: classified.sanitized.representationFlags.length > 0
        ? `Sensitive name/path hint or representation flag (${classified.sanitized.representationFlags.join(', ')})`
        : 'Sensitive filename or path naming hint observed',
    });
  }

  if (classified.classificationConflict) {
    matchedRules.push({
      ruleId: 'MEDIA-OBS-001',
      category: 'conflict',
      detail: `Suffix/MIME disagreement (${classified.suffixClass ?? 'unknown'} vs ${classified.normalizedMime ?? 'unknown'}); retained as unknown`,
    });
  } else {
    const isCsvExport =
      classified.suffixClass === 'csv' ||
      classified.normalizedMime === 'text/csv' ||
      classified.normalizedMime === 'application/csv';
    if (isCsvExport) {
      matchedRules.push({
        ruleId: 'MEDIA-DATA-001',
        category: 'class',
        detail:
          classified.normalizedMime === 'text/csv' || classified.normalizedMime === 'application/csv'
            ? `Tabular CSV data export observed via MIME (${classified.normalizedMime})`
            : 'Tabular CSV data export observed via suffix (.csv)',
      });
    }
    if (classified.hasMimeClassification === true) {
      matchedRules.push({
        ruleId: 'MEDIA-CLASS-002',
        category: 'class',
        detail: `Classified via MIME (${classified.normalizedMime ?? 'unknown'})`,
      });
    }
    if (classified.hasSuffixOrHostedClassification === true) {
      matchedRules.push({
        ruleId: 'MEDIA-CLASS-001',
        category: 'class',
        detail: classified.sanitized.hostedService
          ? 'Classified via hosted document route'
          : `Classified via suffix (.${classified.suffixClass ?? 'unknown'})`,
      });
    }
  }

  if (matchedRules.length === 0) {
    matchedRules.push({
      ruleId: 'MEDIA-OBS-001',
      category: 'observation',
      detail: classified.sanitized.isOpaqueBlob
        ? 'Opaque blob reference observed (transfer/source unverified)'
        : 'Passive media/resource observation fallback',
    });
  }

  return selectPrimaryRuleFromMatches(matchedRules);
}

/** Pure builder helper mapping ClassifiedMediaCandidate into ResourceObservationV1 summary. */
export function buildObservationSummary(
  classified: ClassifiedMediaCandidate,
  raw: RawDomResourceCandidate,
  scopeStatus: Lead['scopeStatus'],
  documentGeneration: number,
  routeGeneration: number,
  now: number,
  responseHint?: MediaResponseMetadataHint,
): MediaObservationMetadata {
  const declaredReferenceObserved = raw.observationKind === 'declared-reference';
  const resourceTimingEntryObserved = raw.observationKind === 'resource-timing-entry';
  const responseMetadataObserved = responseHint !== undefined || raw.observationKind === 'response-metadata';

  const evidenceStates: MediaObservationMetadata['evidenceStates'] = ['observed-in-page'];
  if (declaredReferenceObserved) evidenceStates.push('declared-reference');
  if (resourceTimingEntryObserved) evidenceStates.push('browser-resource-entry');
  if (responseMetadataObserved) evidenceStates.push('response-metadata-observed');
  evidenceStates.push('access-not-checked');

  const ruleEval = evaluateMediaRules(classified);

  return {
    mediaSpecVersion: MEDIA_SPEC_VERSION,
    resourceClass: classified.resourceClass,
    subtype: 'media-resource',
    observedVia: raw.observedVia,
    observationKind: responseHint !== undefined ? 'response-metadata' : raw.observationKind,
    sourceName: raw.sourceName.slice(0, MEDIA_LIMITS.maxSourceNameLen),
    ...(raw.initiatorType !== undefined && raw.initiatorType.length > 0
      ? { initiatorType: raw.initiatorType.slice(0, MEDIA_LIMITS.maxInitiatorTypeLen) }
      : {}),
    sanitizedUrl: classified.sanitized.sanitizedUrl,
    identity: classified.sanitized.identity,
    variantCount: 1,
    ...(classified.normalizedMime !== undefined ? { mimeType: classified.normalizedMime } : {}),
    ...(classified.suffixClass !== undefined ? { suffixClass: classified.suffixClass } : {}),
    ...(classified.sanitized.hostedService ? { hostedService: true } : {}),
    ...(classified.classificationConflict ? { classificationConflict: true } : {}),
    evidenceStage: classified.classificationSource !== 'unknown' ? 'classified' : 'observed',
    hadQuery: classified.sanitized.hadQuery,
    sensitiveQueryKeyPresent: classified.sanitized.sensitiveQueryKeyPresent,
    queryRedacted: classified.sanitized.queryRedacted,
    signedUrlFamily: classified.sanitized.signedUrlFamily,
    ...(classified.sanitized.representationFlags.length > 0
      ? { representationFlags: classified.sanitized.representationFlags }
      : {}),
    ...(classified.sanitized.listingQueryClue ? { listingQueryClue: true } : {}),
    ...(classified.sanitized.expiryBucket !== 'none' ? { expiryBucket: classified.sanitized.expiryBucket } : {}),
    ...(responseHint?.contentLengthBucket ? { sizeBucket: responseHint.contentLengthBucket } : {}),
    ...(responseHint?.etagValidatorShape ? { etagShape: responseHint.etagValidatorShape } : {}),
    ...(classified.dispositionMismatch === true ? { dispositionMismatch: true } : {}),
    ...(classified.basenameMismatch === true ? { basenameMismatch: true } : {}),
    declaredReferenceObserved,
    resourceTimingEntryObserved,
    responseMetadataObserved,
    matchedRules: ruleEval.matchedRules,
    evidenceStates,
    scopeStatus,
    documentGeneration,
    routeGeneration,
    observedAt: now,
    isBareImage: classified.isBareImage,
    hasSensitiveContextClue: classified.hasSensitiveContextClue,
  };
}
