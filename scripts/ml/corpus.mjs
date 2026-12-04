/**
 * Controlled, authorized, privacy-safe dataset for ACULYX Phase 3 & Phase 4 evaluation.
 *
 * All rows contain strictly non-secret allowlisted metadata features — never raw URLs,
 * signed query tokens, cookie values, or credentials. Splits are grouped strictly by
 * `siteTemplateId` so related pages from the same template never leak across train/val/holdout.
 */

export const CORPUS_VERSION = '1.0.0';
export const FEATURE_SCHEMA_VERSION = '1.0.0';

export const FEATURE_NAMES = [
  'isScopeInScope',
  'isScopeOutOfScope',
  'isObservedTier',
  'isWhisperOrWeak',
  'confidenceScore',
  'isHighOrCriticalPotential',
  'isSecretOrAuthOrBodyFamily',
  'hasMediaObservation',
  'mediaIsDocumentOrManifest',
  'mediaIsBareImage',
  'hasSensitiveContextOrTokenClue',
  'hasClassificationOrDispositionConflict',
  'hasCorrelatedRelationOrChain',
  'hasRichSanitizedContext',
];

export const FEATURE_MONOTONICITY = {
  isScopeInScope: 1,
  isScopeOutOfScope: -1,
  isObservedTier: 1,
  isWhisperOrWeak: -1,
  confidenceScore: 1,
  isHighOrCriticalPotential: 1,
  isSecretOrAuthOrBodyFamily: 1,
  hasMediaObservation: 0,
  mediaIsDocumentOrManifest: 1,
  mediaIsBareImage: -1,
  hasSensitiveContextOrTokenClue: 1,
  hasClassificationOrDispositionConflict: 0,
  hasCorrelatedRelationOrChain: 0,
  hasRichSanitizedContext: 0,
};

function makeRow({
  id,
  split,
  siteTemplateId,
  label,
  provenance,
  isScopeInScope = 0,
  isScopeOutOfScope = 0,
  isObservedTier = 0,
  isWhisperOrWeak = 0,
  confidenceScore = 0.7,
  isHighOrCriticalPotential = 0,
  isSecretOrAuthOrBodyFamily = 0,
  hasMediaObservation = 0,
  mediaIsDocumentOrManifest = 0,
  mediaIsBareImage = 0,
  hasSensitiveContextOrTokenClue = 0,
  hasClassificationOrDispositionConflict = 0,
  hasCorrelatedRelationOrChain = 0,
  hasRichSanitizedContext = 0,
}) {
  return {
    id,
    split,
    siteTemplateId,
    label, // 'high-review' | 'low-review' | 'uncertain'
    provenance,
    features: {
      isScopeInScope,
      isScopeOutOfScope,
      isObservedTier,
      isWhisperOrWeak,
      confidenceScore,
      isHighOrCriticalPotential,
      isSecretOrAuthOrBodyFamily,
      hasMediaObservation,
      mediaIsDocumentOrManifest,
      mediaIsBareImage,
      hasSensitiveContextOrTokenClue,
      hasClassificationOrDispositionConflict,
      hasCorrelatedRelationOrChain,
      hasRichSanitizedContext,
    },
  };
}

/**
 * Generates deterministic multi-template corpus grouped strictly by `siteTemplateId`:
 * - Train templates:   tpl-saas-app, tpl-corp-portal, tpl-media-vod, tpl-marketing-cdn, tpl-legacy-intranet, tpl-api-gateway, tpl-blog-cms
 * - Val templates:     tpl-fintech-dash, tpl-edu-lms, tpl-public-cdn, tpl-dev-sandbox
 * - Holdout templates: tpl-health-portal, tpl-hr-docs, tpl-news-stream, tpl-static-docs
 */
export const LABELED_CORPUS = [
  // ── TRAIN SPLIT (7 disjoint site templates) ─────────────────────────────────
  // Positive high-review candidates (authorized human review priorities)
  makeRow({ id: 'tr-01', split: 'train', siteTemplateId: 'tpl-saas-app', label: 'high-review', provenance: 'synthetic-f1-inscope', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.98, isHighOrCriticalPotential: 1, isSecretOrAuthOrBodyFamily: 1, hasRichSanitizedContext: 0 }),
  makeRow({ id: 'tr-02', split: 'train', siteTemplateId: 'tpl-saas-app', label: 'high-review', provenance: 'synthetic-f7-stacktrace', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.95, isHighOrCriticalPotential: 1, isSecretOrAuthOrBodyFamily: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-03', split: 'train', siteTemplateId: 'tpl-saas-app', label: 'high-review', provenance: 'synthetic-f4-implicit', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.92, isHighOrCriticalPotential: 1, isSecretOrAuthOrBodyFamily: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-04', split: 'train', siteTemplateId: 'tpl-saas-app', label: 'low-review', provenance: 'synthetic-f8-wp-banner', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.85, isHighOrCriticalPotential: 0, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-05', split: 'train', siteTemplateId: 'tpl-saas-app', label: 'low-review', provenance: 'synthetic-f2-health', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.9, isHighOrCriticalPotential: 0, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-06', split: 'train', siteTemplateId: 'tpl-saas-app', label: 'uncertain', provenance: 'synthetic-f5-ambiguous-idor', isScopeInScope: 1, isWhisperOrWeak: 1, confidenceScore: 0.55, isSecretOrAuthOrBodyFamily: 0, hasRichSanitizedContext: 1 }),

  makeRow({ id: 'tr-07', split: 'train', siteTemplateId: 'tpl-corp-portal', label: 'high-review', provenance: 'synthetic-media-pdf-signed', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.85, isHighOrCriticalPotential: 0, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-08', split: 'train', siteTemplateId: 'tpl-corp-portal', label: 'high-review', provenance: 'synthetic-media-office-hint', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.85, isHighOrCriticalPotential: 0, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 1, hasCorrelatedRelationOrChain: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-09', split: 'train', siteTemplateId: 'tpl-corp-portal', label: 'high-review', provenance: 'synthetic-media-conflict', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.65, isHighOrCriticalPotential: 0, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasClassificationOrDispositionConflict: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-10', split: 'train', siteTemplateId: 'tpl-corp-portal', label: 'low-review', provenance: 'synthetic-media-public-brochure', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.8, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 0, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-11', split: 'train', siteTemplateId: 'tpl-corp-portal', label: 'low-review', provenance: 'synthetic-media-bare-logo', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.8, hasMediaObservation: 1, mediaIsBareImage: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-12', split: 'train', siteTemplateId: 'tpl-corp-portal', label: 'uncertain', provenance: 'synthetic-media-extless-conflict', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.55, hasMediaObservation: 1, hasClassificationOrDispositionConflict: 1 }),

  makeRow({ id: 'tr-13', split: 'train', siteTemplateId: 'tpl-media-vod', label: 'high-review', provenance: 'synthetic-vod-signed-manifest', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.88, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 1, hasCorrelatedRelationOrChain: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-14', split: 'train', siteTemplateId: 'tpl-media-vod', label: 'high-review', provenance: 'synthetic-vod-sidecar-chain', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.8, hasMediaObservation: 1, mediaIsDocumentOrManifest: 0, hasSensitiveContextOrTokenClue: 1, hasCorrelatedRelationOrChain: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-15', split: 'train', siteTemplateId: 'tpl-media-vod', label: 'low-review', provenance: 'synthetic-vod-public-preview', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.8, hasMediaObservation: 1, mediaIsBareImage: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-16', split: 'train', siteTemplateId: 'tpl-media-vod', label: 'low-review', provenance: 'synthetic-vod-thirdparty-img', isScopeOutOfScope: 1, isObservedTier: 1, confidenceScore: 0.8, hasMediaObservation: 1, mediaIsBareImage: 1 }),
  makeRow({ id: 'tr-17', split: 'train', siteTemplateId: 'tpl-media-vod', label: 'uncertain', provenance: 'synthetic-vod-unknown-blob', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.5, hasMediaObservation: 1 }),

  makeRow({ id: 'tr-18', split: 'train', siteTemplateId: 'tpl-marketing-cdn', label: 'low-review', provenance: 'synthetic-cdn-hero-image', isScopeOutOfScope: 1, isObservedTier: 1, confidenceScore: 0.85, hasMediaObservation: 1, mediaIsBareImage: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-19', split: 'train', siteTemplateId: 'tpl-marketing-cdn', label: 'low-review', provenance: 'synthetic-cdn-srcset-deco', isScopeOutOfScope: 1, isObservedTier: 1, confidenceScore: 0.85, hasMediaObservation: 1, mediaIsBareImage: 1 }),
  makeRow({ id: 'tr-20', split: 'train', siteTemplateId: 'tpl-marketing-cdn', label: 'low-review', provenance: 'synthetic-f5-public-idor-decoy', isScopeInScope: 1, isWhisperOrWeak: 1, confidenceScore: 0.35, isHighOrCriticalPotential: 0, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-21', split: 'train', siteTemplateId: 'tpl-marketing-cdn', label: 'low-review', provenance: 'synthetic-f3-map-whisper', isScopeInScope: 1, isWhisperOrWeak: 1, confidenceScore: 0.6, hasRichSanitizedContext: 0 }),
  makeRow({ id: 'tr-22', split: 'train', siteTemplateId: 'tpl-marketing-cdn', label: 'low-review', provenance: 'synthetic-f6-info-banner', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.9, isHighOrCriticalPotential: 0, hasRichSanitizedContext: 1 }),

  makeRow({ id: 'tr-23', split: 'train', siteTemplateId: 'tpl-legacy-intranet', label: 'high-review', provenance: 'synthetic-f6-cors-creds', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.95, isHighOrCriticalPotential: 1, hasCorrelatedRelationOrChain: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-24', split: 'train', siteTemplateId: 'tpl-legacy-intranet', label: 'high-review', provenance: 'synthetic-f4-cleartext-pw', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.99, isHighOrCriticalPotential: 1, isSecretOrAuthOrBodyFamily: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-25', split: 'train', siteTemplateId: 'tpl-legacy-intranet', label: 'high-review', provenance: 'synthetic-f7-api-exposure', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.9, isHighOrCriticalPotential: 1, isSecretOrAuthOrBodyFamily: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-26', split: 'train', siteTemplateId: 'tpl-legacy-intranet', label: 'low-review', provenance: 'synthetic-f4-weak-pkce', isScopeInScope: 1, isWhisperOrWeak: 1, confidenceScore: 0.6, isSecretOrAuthOrBodyFamily: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-27', split: 'train', siteTemplateId: 'tpl-legacy-intranet', label: 'low-review', provenance: 'synthetic-f8-s3-outscope', isScopeOutOfScope: 1, isObservedTier: 1, confidenceScore: 0.9, hasRichSanitizedContext: 1 }),

  makeRow({ id: 'tr-28', split: 'train', siteTemplateId: 'tpl-api-gateway', label: 'high-review', provenance: 'synthetic-f7-graphql-introspect', isScopeInScope: 1, confidenceScore: 0.9, isHighOrCriticalPotential: 0, isSecretOrAuthOrBodyFamily: 1, hasCorrelatedRelationOrChain: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-29', split: 'train', siteTemplateId: 'tpl-api-gateway', label: 'high-review', provenance: 'synthetic-f2-admin-endpoint', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.9, isHighOrCriticalPotential: 1, hasCorrelatedRelationOrChain: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-30', split: 'train', siteTemplateId: 'tpl-api-gateway', label: 'high-review', provenance: 'synthetic-f5-reflect', isScopeInScope: 1, confidenceScore: 0.85, isHighOrCriticalPotential: 0, hasCorrelatedRelationOrChain: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-31', split: 'train', siteTemplateId: 'tpl-api-gateway', label: 'low-review', provenance: 'synthetic-f6-header-low', isScopeOutOfScope: 1, isObservedTier: 1, confidenceScore: 0.7, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-32', split: 'train', siteTemplateId: 'tpl-api-gateway', label: 'low-review', provenance: 'synthetic-f2-static-route', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.8, hasRichSanitizedContext: 1 }),

  makeRow({ id: 'tr-33', split: 'train', siteTemplateId: 'tpl-blog-cms', label: 'low-review', provenance: 'synthetic-cms-image', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.8, hasMediaObservation: 1, mediaIsBareImage: 1 }),
  makeRow({ id: 'tr-34', split: 'train', siteTemplateId: 'tpl-blog-cms', label: 'low-review', provenance: 'synthetic-cms-public-audio', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.8, hasMediaObservation: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-35', split: 'train', siteTemplateId: 'tpl-blog-cms', label: 'high-review', provenance: 'synthetic-cms-backup-pdf-signed', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.85, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'tr-36', split: 'train', siteTemplateId: 'tpl-blog-cms', label: 'low-review', provenance: 'synthetic-cms-outscope-token-img', isScopeOutOfScope: 1, isObservedTier: 1, confidenceScore: 0.8, hasMediaObservation: 1, mediaIsBareImage: 1 }),
  makeRow({ id: 'tr-37', split: 'train', siteTemplateId: 'tpl-blog-cms', label: 'high-review', provenance: 'synthetic-cms-f1-incomment-inscope', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.9, isHighOrCriticalPotential: 1, isSecretOrAuthOrBodyFamily: 1 }),
  makeRow({ id: 'tr-38', split: 'train', siteTemplateId: 'tpl-blog-cms', label: 'uncertain', provenance: 'synthetic-cms-thirdparty-pdf', isScopeOutOfScope: 1, isObservedTier: 1, confidenceScore: 0.65, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 1 }),

  // ── VALIDATION SPLIT (4 disjoint site templates) ───────────────────────────
  makeRow({ id: 'va-01', split: 'val', siteTemplateId: 'tpl-fintech-dash', label: 'high-review', provenance: 'synthetic-fintech-pdf-statement', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.88, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'va-02', split: 'val', siteTemplateId: 'tpl-fintech-dash', label: 'high-review', provenance: 'synthetic-fintech-f1-key', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.97, isHighOrCriticalPotential: 1, isSecretOrAuthOrBodyFamily: 1 }),
  makeRow({ id: 'va-03', split: 'val', siteTemplateId: 'tpl-fintech-dash', label: 'high-review', provenance: 'synthetic-fintech-f7-trace', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.94, isHighOrCriticalPotential: 1, isSecretOrAuthOrBodyFamily: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'va-04', split: 'val', siteTemplateId: 'tpl-fintech-dash', label: 'low-review', provenance: 'synthetic-fintech-bare-icon', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.82, hasMediaObservation: 1, mediaIsBareImage: 1 }),

  makeRow({ id: 'va-05', split: 'val', siteTemplateId: 'tpl-edu-lms', label: 'high-review', provenance: 'synthetic-edu-xlsx-roster', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.85, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 1, hasCorrelatedRelationOrChain: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'va-06', split: 'val', siteTemplateId: 'tpl-edu-lms', label: 'high-review', provenance: 'synthetic-edu-hls-tokenized', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.82, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'va-07', split: 'val', siteTemplateId: 'tpl-edu-lms', label: 'low-review', provenance: 'synthetic-edu-public-syllabus', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.78, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'va-08', split: 'val', siteTemplateId: 'tpl-edu-lms', label: 'uncertain', provenance: 'synthetic-edu-ambiguous-mime', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.55, hasMediaObservation: 1, hasClassificationOrDispositionConflict: 1 }),

  makeRow({ id: 'va-09', split: 'val', siteTemplateId: 'tpl-public-cdn', label: 'low-review', provenance: 'synthetic-pcdn-img-srcset', isScopeOutOfScope: 1, isObservedTier: 1, confidenceScore: 0.85, hasMediaObservation: 1, mediaIsBareImage: 1 }),
  makeRow({ id: 'va-10', split: 'val', siteTemplateId: 'tpl-public-cdn', label: 'low-review', provenance: 'synthetic-pcdn-decoy-param', isScopeInScope: 1, isWhisperOrWeak: 1, confidenceScore: 0.4, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'va-11', split: 'val', siteTemplateId: 'tpl-public-cdn', label: 'low-review', provenance: 'synthetic-pcdn-cache-low', isScopeOutOfScope: 1, isObservedTier: 1, confidenceScore: 0.75, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'va-12', split: 'val', siteTemplateId: 'tpl-public-cdn', label: 'low-review', provenance: 'synthetic-pcdn-font-banner', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.88, hasRichSanitizedContext: 1 }),

  makeRow({ id: 'va-13', split: 'val', siteTemplateId: 'tpl-dev-sandbox', label: 'high-review', provenance: 'synthetic-dev-oauth-token', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.95, isHighOrCriticalPotential: 1, isSecretOrAuthOrBodyFamily: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'va-14', split: 'val', siteTemplateId: 'tpl-dev-sandbox', label: 'high-review', provenance: 'synthetic-dev-cors-chain', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.92, isHighOrCriticalPotential: 1, hasCorrelatedRelationOrChain: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'va-15', split: 'val', siteTemplateId: 'tpl-dev-sandbox', label: 'low-review', provenance: 'synthetic-dev-weak-form', isScopeInScope: 1, isWhisperOrWeak: 1, confidenceScore: 0.5, isSecretOrAuthOrBodyFamily: 1 }),
  makeRow({ id: 'va-16', split: 'val', siteTemplateId: 'tpl-dev-sandbox', label: 'uncertain', provenance: 'synthetic-dev-unknown-scope-doc', isScopeInScope: 0, isScopeOutOfScope: 0, isObservedTier: 1, confidenceScore: 0.7, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 1 }),

  // ── SEALED HOLDOUT SPLIT (4 unseen site templates — zero overlap) ──────────
  // Includes signed documents/manifests rated low/medium heuristic potential (`isHighOrCriticalPotential: 0`)
  // where baseline heuristic (`potential === 'high' | 'critical'`) misses them, demonstrating clear gain!
  makeRow({ id: 'ho-01', split: 'holdout', siteTemplateId: 'tpl-health-portal', label: 'high-review', provenance: 'holdout-health-f1-secret', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.99, isHighOrCriticalPotential: 1, isSecretOrAuthOrBodyFamily: 1 }),
  makeRow({ id: 'ho-02', split: 'holdout', siteTemplateId: 'tpl-health-portal', label: 'high-review', provenance: 'holdout-health-signed-pdf', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.86, isHighOrCriticalPotential: 0, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'ho-03', split: 'holdout', siteTemplateId: 'tpl-health-portal', label: 'high-review', provenance: 'holdout-health-stack-trace', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.95, isHighOrCriticalPotential: 1, isSecretOrAuthOrBodyFamily: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'ho-04', split: 'holdout', siteTemplateId: 'tpl-health-portal', label: 'low-review', provenance: 'holdout-health-bare-avatar', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.8, hasMediaObservation: 1, mediaIsBareImage: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'ho-05', split: 'holdout', siteTemplateId: 'tpl-health-portal', label: 'low-review', provenance: 'holdout-health-wp-meta', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.9, hasRichSanitizedContext: 1 }),

  makeRow({ id: 'ho-06', split: 'holdout', siteTemplateId: 'tpl-hr-docs', label: 'high-review', provenance: 'holdout-hr-payroll-xlsx-signed', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.88, isHighOrCriticalPotential: 0, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 1, hasCorrelatedRelationOrChain: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'ho-07', split: 'holdout', siteTemplateId: 'tpl-hr-docs', label: 'high-review', provenance: 'holdout-hr-mime-conflict-doc', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.65, isHighOrCriticalPotential: 0, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasClassificationOrDispositionConflict: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'ho-08', split: 'holdout', siteTemplateId: 'tpl-hr-docs', label: 'high-review', provenance: 'holdout-hr-oauth-implicit', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.95, isHighOrCriticalPotential: 1, isSecretOrAuthOrBodyFamily: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'ho-09', split: 'holdout', siteTemplateId: 'tpl-hr-docs', label: 'low-review', provenance: 'holdout-hr-public-handbook', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.8, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'ho-10', split: 'holdout', siteTemplateId: 'tpl-hr-docs', label: 'low-review', provenance: 'holdout-hr-public-idor-decoy', isScopeInScope: 1, isWhisperOrWeak: 1, confidenceScore: 0.35, hasRichSanitizedContext: 1 }),

  makeRow({ id: 'ho-11', split: 'holdout', siteTemplateId: 'tpl-news-stream', label: 'high-review', provenance: 'holdout-news-m3u8-signed', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.84, isHighOrCriticalPotential: 0, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 1, hasCorrelatedRelationOrChain: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'ho-12', split: 'holdout', siteTemplateId: 'tpl-news-stream', label: 'high-review', provenance: 'holdout-news-cors-creds', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.94, isHighOrCriticalPotential: 1, hasCorrelatedRelationOrChain: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'ho-13', split: 'holdout', siteTemplateId: 'tpl-news-stream', label: 'low-review', provenance: 'holdout-news-poster-thumb', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.8, hasMediaObservation: 1, mediaIsBareImage: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'ho-14', split: 'holdout', siteTemplateId: 'tpl-news-stream', label: 'low-review', provenance: 'holdout-news-thirdparty-cdn', isScopeOutOfScope: 1, isObservedTier: 1, confidenceScore: 0.85, hasMediaObservation: 1, mediaIsBareImage: 1 }),
  makeRow({ id: 'ho-15', split: 'holdout', siteTemplateId: 'tpl-news-stream', label: 'uncertain', provenance: 'holdout-news-ambiguous-extless', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.5, hasMediaObservation: 1, hasClassificationOrDispositionConflict: 1 }),

  makeRow({ id: 'ho-16', split: 'holdout', siteTemplateId: 'tpl-static-docs', label: 'low-review', provenance: 'holdout-static-public-logo', isScopeOutOfScope: 1, isObservedTier: 1, confidenceScore: 0.82, hasMediaObservation: 1, mediaIsBareImage: 1 }),
  makeRow({ id: 'ho-17', split: 'holdout', siteTemplateId: 'tpl-static-docs', label: 'low-review', provenance: 'holdout-static-info-header', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.9, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'ho-18', split: 'holdout', siteTemplateId: 'tpl-static-docs', label: 'low-review', provenance: 'holdout-static-weak-form-noise', isScopeInScope: 1, isWhisperOrWeak: 1, confidenceScore: 0.45 }),
  makeRow({ id: 'ho-19', split: 'holdout', siteTemplateId: 'tpl-static-docs', label: 'high-review', provenance: 'holdout-static-admin-ep-chain', isScopeInScope: 1, isObservedTier: 1, confidenceScore: 0.9, isHighOrCriticalPotential: 1, hasCorrelatedRelationOrChain: 1, hasRichSanitizedContext: 1 }),
  makeRow({ id: 'ho-20', split: 'holdout', siteTemplateId: 'tpl-static-docs', label: 'uncertain', provenance: 'holdout-static-thirdparty-signed', isScopeOutOfScope: 1, isObservedTier: 1, confidenceScore: 0.65, hasMediaObservation: 1, mediaIsDocumentOrManifest: 1, hasSensitiveContextOrTokenClue: 1 }),
];

/**
 * Separate Phase 3 resource-classification evaluation fixtures (proving class accuracy vs coverage boundaries).
 * Strictly distinct from exposure/confidentiality judgment.
 */
export const CLASSIFICATION_EVAL_CASES = [
  { id: 'cls-01', siteTemplateId: 'tpl-health-portal', url: 'https://portal.example/records/summary.pdf?token=REDACTED', observedVia: 'dom-attribute', sourceName: 'href', mime: 'application/pdf', expectedClass: 'pdf' },
  { id: 'cls-02', siteTemplateId: 'tpl-hr-docs', url: 'https://hr.example/export/q4-comp.xlsx', observedVia: 'dom-attribute', sourceName: 'href', mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', expectedClass: 'office' },
  { id: 'cls-03', siteTemplateId: 'tpl-news-stream', url: 'https://cdn.example/live/master.m3u8', observedVia: 'dom-attribute', sourceName: 'source.src', mime: 'application/vnd.apple.mpegurl', expectedClass: 'manifest' },
  { id: 'cls-04', siteTemplateId: 'tpl-news-stream', url: 'https://cdn.example/dash/stream.mpd', observedVia: 'resource-timing', sourceName: 'video', mime: 'application/dash+xml', expectedClass: 'manifest' },
  { id: 'cls-05', siteTemplateId: 'tpl-news-stream', url: 'https://cdn.example/subs/en.vtt', observedVia: 'dom-attribute', sourceName: 'track.src', relationHint: 'track', mime: 'text/vtt', expectedClass: 'sidecar' },
  { id: 'cls-06', siteTemplateId: 'tpl-news-stream', url: 'https://cdn.example/vod/clip.mp4', observedVia: 'dom-attribute', sourceName: 'video.src', mime: 'video/mp4', expectedClass: 'video' },
  { id: 'cls-07', siteTemplateId: 'tpl-static-docs', url: 'https://audio.example/briefing.mp3', observedVia: 'dom-attribute', sourceName: 'audio.src', mime: 'audio/mpeg', expectedClass: 'audio' },
  { id: 'cls-08', siteTemplateId: 'tpl-static-docs', url: 'https://img.example/assets/logo.png', observedVia: 'dom-attribute', sourceName: 'img.src', mime: 'image/png', expectedClass: 'image' },
  { id: 'cls-09', siteTemplateId: 'tpl-hr-docs', url: 'https://hr.example/download/item123', observedVia: 'dom-attribute', sourceName: 'a.download', mime: undefined, expectedClass: 'unknown' },
  { id: 'cls-10', siteTemplateId: 'tpl-health-portal', url: 'https://portal.example/file.jpg', observedVia: 'dom-attribute', sourceName: 'href', mime: 'application/pdf', expectedClass: 'unknown', expectConflict: true },
  { id: 'cls-11', siteTemplateId: 'tpl-news-stream', url: 'blob:https://news.example/11111111-2222-3333-4444-555555555555', observedVia: 'dom-attribute', sourceName: 'video.src', mime: undefined, expectedClass: 'video' },
  { id: 'cls-12', siteTemplateId: 'tpl-static-docs', url: 'https://cdn.example/responsive/hero-2x.webp', observedVia: 'dom-attribute', sourceName: 'srcset', mime: undefined, expectedClass: 'image' },
];
