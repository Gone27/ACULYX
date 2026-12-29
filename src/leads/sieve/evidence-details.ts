import { readExplanation } from '../explanation';
import { normalizeLeadFamily, type Lead } from '../types';
import { redactAllSecrets } from '../../shared/reporting/report-builder';
import {
  sanitizeEvidenceExcerpt,
  isExcerptDisallowedLead,
  MAX_EVIDENCE_EXCERPT_CHARS,
} from './mask';

export const SECRET_NOT_RETAINED_NOTICE =
  'Secret value is intentionally hidden; the original was not retained.';

export const MASKED_FORMAT_NOTE =
  'Only a short prefix/suffix, length, and SHA-256 fingerprint are kept for deduplication.';

export const NO_EXCERPT_RETAINED_NOTICE = 'No additional safe excerpt was retained.';

export const EVIDENCE_DETAILS_SHOW_LABEL = 'View evidence details';
export const EVIDENCE_DETAILS_HIDE_LABEL = 'Hide evidence details';

export interface EvidenceDetailItem {
  label: string;
  value: string;
  multiline: boolean;
}

export interface EvidenceDetailsViewModel {
  hasDetails: boolean;
  secretNotice?: string;
  maskedFormatNote?: string;
  noExcerptNotice?: string;
  truncationNotice?: string;
  items: EvidenceDetailItem[];
  provenance: string;
}

/**
 * Normalizes a lead ID into a DOM-safe identifier suffix for aria-controls/id pairing.
 */
export function buildEvidenceDetailsContainerId(leadId: string, cardIndex: number, prefix = ''): string {
  const safe = (typeof leadId === 'string' && leadId.length > 0 ? leadId : 'unknown')
    .replace(/[^a-zA-Z0-9_-]/g, '_');
  const ns = prefix.length > 0 ? `${prefix.replace(/[^a-zA-Z0-9_-]/g, '_')}-` : '';
  return `sp-lead-evidence-${ns}${safe}-${cardIndex}`;
}

/**
 * Builds the safe, defensively re-redacted evidence disclosure view model for a lead card.
 * Suppresses the disclosure button (`hasDetails: false`) when no additional retained
 * context, extracted names, safe excerpt, or masked-credential explanation exists.
 */
export function buildEvidenceDetailsViewModel(lead: Lead): EvidenceDetailsViewModel {
  const evidence = lead.evidence;
  const family = normalizeLeadFamily(lead.family).family;
  const ruleId = typeof lead.ruleId === 'string' ? lead.ruleId : 'unknown';
  const isCredentialMasked = family === 'F1';

  const rawPreview = typeof evidence?.preview === 'string' ? evidence.preview.trim() : '';
  const rawLocation = typeof evidence?.location === 'string' ? evidence.location.trim() : '';
  const rawContext = typeof evidence?.context === 'string' ? evidence.context.trim() : '';
  const context = rawContext.length > 0 ? redactAllSecrets(rawContext) : undefined;

  const rawNames = Array.isArray(evidence?.extractedNames) ? evidence.extractedNames : [];
  const extractedNames = rawNames
    .filter((name): name is string => typeof name === 'string' && name.trim().length > 0)
    .map((name) => redactAllSecrets(name.trim()));

  const rawExcerpt = typeof evidence?.sanitizedExcerpt === 'string' ? evidence.sanitizedExcerpt : '';
  const excerptDisallowed = isExcerptDisallowedLead(family, ruleId);
  const excerptResult =
    !excerptDisallowed && rawExcerpt.trim().length > 0
      ? sanitizeEvidenceExcerpt(
          rawExcerpt,
          MAX_EVIDENCE_EXCERPT_CHARS,
          evidence?.excerptTruncated === true,
        )
      : undefined;

  const explanation = readExplanation(lead.explain, ruleId);
  const hasDetails = explanation !== undefined ||
    isCredentialMasked ||
    context !== undefined ||
    extractedNames.length > 0 ||
    excerptResult !== undefined;

  const items: EvidenceDetailItem[] = [];
  if (explanation) {
    for (const [label, value] of [['Observed', explanation.observed], ['Inference', explanation.inferred],
      ['Unverified', explanation.notVerified], ['Possible explanations', explanation.likelyConfusions],
      ['Manual review', explanation.howToVerify]] as const) items.push({ label, value, multiline: false });
  }
  if (rawPreview.length > 0) {
    items.push({
      label: isCredentialMasked ? 'Masked preview' : 'Preview',
      value: rawPreview,
      multiline: rawPreview.includes('\n'),
    });
  }
  if (context !== undefined && context.length > 0) {
    items.push({
      label: 'Context',
      value: context,
      multiline: context.includes('\n'),
    });
  }
  if (excerptResult !== undefined) {
    const isMedia = lead.subtype === 'media-resource' || lead.mediaObservation !== undefined;
    items.push({
      label: isMedia ? 'Sanitized resource metadata summary' : 'Sanitized excerpt',
      value: excerptResult.excerpt,
      multiline: true,
    });
  }
  if (extractedNames.length > 0) {
    items.push({
      label: 'Extracted names',
      value: extractedNames.join(', '),
      multiline: false,
    });
  }
  if (rawLocation.length > 0) {
    items.push({
      label: 'Location (masked)',
      value: rawLocation,
      multiline: false,
    });
  }
  if (
    lead.verdict !== undefined &&
    typeof lead.verdict.evidenceStatus === 'string' &&
    lead.verdict.evidenceStatus.length > 0
  ) {
    items.push({
      label: 'Evidence status',
      value: lead.verdict.evidenceStatus,
      multiline: false,
    });
  }

  const provenanceParts: string[] = [
    `Rule: ${ruleId}`,
    `Sensor: ${typeof lead.sourceSensor === 'string' && lead.sourceSensor.length > 0 ? lead.sourceSensor : 'unknown'}`,
  ];
  if (typeof lead.origin === 'string' && lead.origin.length > 0) {
    provenanceParts.push(`Origin: ${redactAllSecrets(lead.origin)}`);
  }
  if (typeof lead.timestamp === 'number' && Number.isFinite(lead.timestamp)) {
    provenanceParts.push(`Observed: ${new Date(lead.timestamp).toISOString()}`);
  }

  const truncationNotice =
    excerptResult !== undefined && excerptResult.truncated
      ? `Excerpt truncated to safe display limit (${MAX_EVIDENCE_EXCERPT_CHARS.toLocaleString('en-US')} characters).`
      : undefined;

  const noExcerptNotice =
    !isCredentialMasked && hasDetails && excerptResult === undefined
      ? NO_EXCERPT_RETAINED_NOTICE
      : undefined;

  return {
    hasDetails,
    ...(isCredentialMasked
      ? { secretNotice: SECRET_NOT_RETAINED_NOTICE, maskedFormatNote: MASKED_FORMAT_NOTE }
      : {}),
    ...(noExcerptNotice !== undefined ? { noExcerptNotice } : {}),
    ...(truncationNotice !== undefined ? { truncationNotice } : {}),
    items,
    provenance: provenanceParts.join(' · '),
  };
}
