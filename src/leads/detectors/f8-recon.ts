import type { Lead } from '../types';
import {
  maskSecret,
  maskLocation,
  sanitizeEvidenceExcerpt,
  extractSanitizedExcerptWindow,
  toExcerptEvidenceFields,
} from '../sieve/mask';

export interface ParsedCloudStorageTopology {
  provider: string;
  account?: string | undefined;
  bucketOrContainer: string;
  pathPrefix: string;
  canonicalUrl: string;
}

const VALID_CLOUD_SEGMENT_RE = /^[a-z0-9._-]+$/i;

/**
 * Pure URL-based cloud storage topology parser over already-observed URLs.
 * Never infers origin reachability, ACLs, or readable objects and issues zero requests.
 */
export function parseCloudStorageUrl(rawUrl: string): ParsedCloudStorageTopology | null {
  if (!rawUrl || rawUrl.length > 2048) return null;

  if (rawUrl.toLowerCase().startsWith('s3://')) {
    const rest = rawUrl.slice(5);
    const slash = rest.indexOf('/');
    const bucket = (slash === -1 ? rest : rest.slice(0, slash)).trim();
    if (!bucket || !VALID_CLOUD_SEGMENT_RE.test(bucket)) return null;
    const rawPrefix = slash === -1 ? '' : rest.slice(slash);
    const pathPrefix = rawPrefix.split('?')[0]?.split('#')[0] ?? '';
    return {
      provider: 'aws',
      bucketOrContainer: bucket,
      pathPrefix: pathPrefix || '/',
      canonicalUrl: `https://${bucket}.s3.amazonaws.com${pathPrefix}`,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;

  const host = parsed.hostname.toLowerCase();
  const pathSegments = parsed.pathname.split('/').filter(Boolean);

  // AWS S3 virtual-hosted: <bucket>.s3(.<region>)?.amazonaws.com or <bucket>.s3-<region>.amazonaws.com
  const awsVirtual = /^([a-z0-9.-]+)\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$/.exec(host);
  if (awsVirtual?.[1] !== undefined) {
    return {
      provider: 'aws',
      bucketOrContainer: awsVirtual[1],
      pathPrefix: parsed.pathname || '/',
      canonicalUrl: parsed.origin,
    };
  }

  // AWS S3 path-style: s3(.<region>)?.amazonaws.com/<bucket>/<prefix...>
  if (/^s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$/.test(host) && pathSegments[0] !== undefined && VALID_CLOUD_SEGMENT_RE.test(pathSegments[0])) {
    return {
      provider: 'aws',
      bucketOrContainer: pathSegments[0],
      pathPrefix: `/${pathSegments.slice(1).join('/')}`,
      canonicalUrl: `${parsed.origin}/${pathSegments[0]}`,
    };
  }

  // GCP Storage: storage.googleapis.com/<bucket>/... or <bucket>.storage.googleapis.com/...
  if (host === 'storage.googleapis.com' && pathSegments[0] !== undefined && VALID_CLOUD_SEGMENT_RE.test(pathSegments[0])) {
    return {
      provider: 'gcp',
      bucketOrContainer: pathSegments[0],
      pathPrefix: `/${pathSegments.slice(1).join('/')}`,
      canonicalUrl: `${parsed.origin}/${pathSegments[0]}`,
    };
  }
  const gcsVirtual = /^([a-z0-9._-]+)\.storage\.googleapis\.com$/.exec(host);
  if (gcsVirtual?.[1] !== undefined) {
    return {
      provider: 'gcp',
      bucketOrContainer: gcsVirtual[1],
      pathPrefix: parsed.pathname || '/',
      canonicalUrl: parsed.origin,
    };
  }

  // Azure Blob: <account>.blob.core.windows.net/<container>/<prefix...>
  const azureBlob = /^([a-z0-9-]+)\.blob\.core\.windows\.net$/.exec(host);
  if (azureBlob?.[1] !== undefined) {
    const firstSeg = pathSegments[0];
    const hasContainer = firstSeg !== undefined && VALID_CLOUD_SEGMENT_RE.test(firstSeg);
    return {
      provider: 'azure',
      account: azureBlob[1],
      bucketOrContainer: hasContainer ? firstSeg : azureBlob[1],
      pathPrefix: hasContainer ? `/${pathSegments.slice(1).join('/')}` : '/',
      canonicalUrl: hasContainer ? `${parsed.origin}/${firstSeg}` : parsed.origin,
    };
  }

  // Cloudflare R2: <account>.r2.cloudflarestorage.com/<bucket>/<prefix...>
  const r2 = /^([a-z0-9-]+)\.r2\.cloudflarestorage\.com$/.exec(host);
  if (r2?.[1] !== undefined) {
    const firstSeg = pathSegments[0];
    const isBucketSeg = firstSeg !== undefined && VALID_CLOUD_SEGMENT_RE.test(firstSeg) && (pathSegments.length >= 2 || !firstSeg.includes('.'));
    return {
      provider: 'cloudflare-r2',
      account: r2[1],
      bucketOrContainer: isBucketSeg ? firstSeg : r2[1],
      pathPrefix: isBucketSeg ? `/${pathSegments.slice(1).join('/')}` : (parsed.pathname || '/'),
      canonicalUrl: isBucketSeg ? `${parsed.origin}/${firstSeg}` : parsed.origin,
    };
  }

  // DigitalOcean Spaces: <bucket>.<region>.digitaloceanspaces.com
  const doSpaces = /^([a-z0-9.-]+)\.[a-z0-9-]+\.digitaloceanspaces\.com$/.exec(host);
  if (doSpaces?.[1] !== undefined) {
    return {
      provider: 'digitalocean',
      bucketOrContainer: doSpaces[1],
      pathPrefix: parsed.pathname || '/',
      canonicalUrl: parsed.origin,
    };
  }

  // Alibaba OSS: <bucket>.oss-<region>.aliyuncs.com
  const ali = /^([a-z0-9.-]+)\.oss-(?:cn|ap|us|eu|me)-[a-z0-9-]+\.aliyuncs\.com$/.exec(host);
  if (ali?.[1] !== undefined) {
    return {
      provider: 'alibaba-oss',
      bucketOrContainer: ali[1],
      pathPrefix: parsed.pathname || '/',
      canonicalUrl: parsed.origin,
    };
  }

  // Oracle OSS: objectstorage.<region>.oraclecloud.com/n/<namespace>/b/<bucket>/o/...
  if (/^objectstorage\.[a-z0-9-]+\.oraclecloud\.com$/.test(host) && pathSegments[0] === 'n' && pathSegments[1] !== undefined) {
    const bucketIdx = pathSegments[2] === 'b' ? 3 : -1;
    const bucket = bucketIdx >= 0 ? pathSegments[bucketIdx] : undefined;
    return {
      provider: 'oracle-oss',
      account: pathSegments[1],
      bucketOrContainer: bucket ?? pathSegments[1],
      pathPrefix: parsed.pathname || '/',
      canonicalUrl: bucket !== undefined ? `${parsed.origin}/n/${pathSegments[1]}/b/${bucket}` : `${parsed.origin}/n/${pathSegments[1]}`,
    };
  }

  // Backblaze B2: <bucket>.s3.<region>.backblazeb2.com
  const b2 = /^([a-z0-9.-]+)\.s3\.[a-z0-9-]+\.backblazeb2\.com$/.exec(host);
  if (b2?.[1] !== undefined) {
    return {
      provider: 'backblaze-b2',
      bucketOrContainer: b2[1],
      pathPrefix: parsed.pathname || '/',
      canonicalUrl: parsed.origin,
    };
  }

  return null;
}

function nextLeadId(prefix: string): string {
  const uid = typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID().replace(/-/g, '').slice(0, 12)
    : Math.random().toString(36).slice(2, 14);
  return `LD-${prefix}-${uid}`;
}

export function detectReconLeads(
  content: string,
  url: string,
  scopeStatus: Lead['scopeStatus'] = 'unknown',
  scopeResolver?: (targetUrl: string) => Lead['scopeStatus']
): Lead[] {
  const leads: Lead[] = [];
  if (!content || typeof content !== 'string') return leads;

  const origin = (() => {
    try {
      return new URL(url).origin;
    } catch {
      return 'https://unknown';
    }
  })();

  // 1. CLD-001: Cloud Bucket & Storage Topology Extraction (no requests, no origin inference)
  const cloudCandidateRegex = /(?:https?:\/\/[^\s"'`<>()]+|s3:\/\/[a-z0-9.\-_]+(?:\/[^\s"'`<>()]*)?)/gi;
  const seenBuckets = new Set<string>();
  let match: RegExpExecArray | null;
  while ((match = cloudCandidateRegex.exec(content)) !== null) {
    const rawCandidate = match[0];
    const topology = parseCloudStorageUrl(rawCandidate);
    if (!topology) continue;

    const bucketKey = `${topology.provider}:${topology.account ?? ''}:${topology.bucketOrContainer}`;
    if (seenBuckets.has(bucketKey)) continue;
    seenBuckets.add(bucketKey);

    const bucketUrl = topology.canonicalUrl;
    let bucketOrigin = origin;
    try {
      bucketOrigin = new URL(bucketUrl).origin;
    } catch {
      // fallback to page origin
    }
    const bucketScope = scopeResolver !== undefined
      ? scopeResolver(bucketUrl)
      : (bucketOrigin === origin ? scopeStatus : 'unknown');

    const topologyDesc = topology.account !== undefined
      ? `${topology.provider.toUpperCase()} account=${topology.account}, container=${topology.bucketOrContainer}, prefix=${topology.pathPrefix}`
      : `${topology.provider.toUpperCase()} bucket=${topology.bucketOrContainer}, prefix=${topology.pathPrefix}`;

    leads.push({
      id: nextLeadId('CLD-BUCKET'),
      ruleId: 'CLD-001',
      family: 'F8',
      tier: 'observed',
      potential: 'low',
      confidence: 0.95,
      title: `Cloud Storage Bucket Reference Disclosed (${topology.provider.toUpperCase()}: ${topology.bucketOrContainer})`,
      needs: ['verify bucket ACLs and public listing/reading permissions'],
      doesNotProve: ['publicly readable or writable cloud bucket', 'origin server access or exposure'],
      evidence: {
        preview: maskSecret(topology.bucketOrContainer),
        location: maskLocation(bucketUrl),
        extractedNames: [
          ...(topology.account !== undefined ? [topology.account] : []),
          topology.bucketOrContainer,
        ],
        context: `${topologyDesc}; ref: ${maskLocation(bucketUrl)}`,
        ...toExcerptEvidenceFields(extractSanitizedExcerptWindow(content, match.index, rawCandidate.length, 120, 280)),
      },
      tags: ['cloud-bucket', 'cloud', 'recon', topology.provider],
      scopeStatus: bucketScope,
      timestamp: Date.now(),
      origin: bucketOrigin,
      url: bucketUrl,
      sourceSensor: 'S3',
      remediation: 'Ensure bucket permissions block public listing and unauthorized reads.',
    });
  }

  // 2. IFR-001: Insecure Iframes, target=_blank, and postMessage
  if (/<iframe[^>]*>/i.test(content)) {
    const iframeMatches = content.match(/<iframe\s+[^>]*>/gi) || [];
    for (const iframe of iframeMatches) {
      if (!iframe.includes('sandbox')) {
        leads.push({
          id: nextLeadId('IFR-NOSANDBOX'),
          ruleId: 'IFR-001',
          family: 'F8',
          tier: 'observed',
          potential: 'low',
          confidence: 0.85,
          title: 'Iframe Embedded Without Sandbox Attribute',
          needs: ['check cross-domain iframe context'],
          doesNotProve: ['framing attack or clickjacking'],
          evidence: {
            preview: maskSecret(iframe.slice(0, 60)),
            location: maskLocation(url),
            ...toExcerptEvidenceFields(sanitizeEvidenceExcerpt(iframe)),
          },
          tags: ['iframe', 'sandbox-missing'],
          scopeStatus,
          timestamp: Date.now(),
          origin,
          url,
          sourceSensor: 'S3',
        });
        break; // one per document
      }
    }
  }

  const postMsgMatch = content.match(/\bpostMessage\s*\([^,]{0,200},\s*["'`]\*["'`]/);
  if (postMsgMatch !== null) {
    leads.push({
      id: nextLeadId('IFR-POSTMSG'),
      ruleId: 'IFR-001',
      family: 'F8',
      tier: 'strong',
      potential: 'medium',
      confidence: 0.8,
      title: 'postMessage Invoked with Wildcard Target Origin (*)',
      needs: ['inspect message payload and recipient listener'],
      doesNotProve: ['data leakage without malicious recipient window'],
      evidence: {
        preview: maskSecret(postMsgMatch[0].slice(0, 80)),
        location: maskLocation(url),
        ...toExcerptEvidenceFields(
          extractSanitizedExcerptWindow(content, postMsgMatch.index ?? 0, postMsgMatch[0].length, 140, 360),
        ),
      },
      tags: ['postmessage', 'wildcard-origin'],
      scopeStatus,
      timestamp: Date.now(),
      origin,
      url,
      sourceSensor: 'S2',
    });
  }

  // 3. TECH-002: Tech Fingerprints (generator meta, wp-content)
  if (content.includes('wp-content') || content.includes('wp-includes')) {
    const wpIdx = Math.max(content.indexOf('wp-content'), content.indexOf('wp-includes'));
    leads.push({
      id: nextLeadId('TECH-WP'),
      ruleId: 'TECH-002',
      family: 'F8',
      tier: 'observed',
      potential: 'info',
      confidence: 1.0,
      title: 'WordPress Technology Fingerprint Observed',
      needs: ['reconnaissance only'],
      doesNotProve: ['vulnerability'],
      evidence: {
        preview: maskSecret('WordPress asset path wp-content'),
        location: maskLocation(url),
        context: 'Observed WordPress asset marker (wp-content / wp-includes) in document/script',
        ...(wpIdx >= 0
          ? toExcerptEvidenceFields(extractSanitizedExcerptWindow(content, wpIdx, 10, 120, 280))
          : {}),
      },
      tags: ['tech-fingerprint', 'wordpress'],
      scopeStatus,
      timestamp: Date.now(),
      origin,
      url,
      sourceSensor: 'S3',
    });
  }

  return leads;
}
