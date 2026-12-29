# ACULYX V5 verification checkpoint

December 16, 2026 · ACULYX 2.0.6

**Status is partial.** The workspace contains implementation files for all ten items in the [V5 proposal](ACULYX_V5_UPGRADE_PLAN.md). The inventory below records the submitted changes. It does not establish that every acceptance criterion passed.

## What this review established

- **A · Record ownership.** New explicit reviews use tab and record identity as well as the masked record fields. Two tabs with identical masked values can keep separate reviews. An earlier review without the new key stays in the dataset. The app cannot safely associate it with an individual current record. Clearing the dataset deletes those older reviews too. Tests cover both orders of pinning and eviction while a session write is pending.
- **B · Permission changes.** A Chromium test runs the built collector against a synthetic worker and resets settings before a pending reply. It checks that there are no selector reads, timing reads or follow-up messages.
- **I · Consent and retention.** The dataset owns both switches. Saving labels requires its own opt-in. Saving snapshots requires a second opt-in. Missing snapshots stay missing, and corrections keep the original snapshot. Tests exercise a failed write, the 180-day expiry boundary, invalid fields and deletion across tabs.
- **I · Preview and controls.** Both settings screens use the same controls. Changing stored reviews invalidates open previews. Schema 3 previews round timestamps to UTC days and replace local identifiers with new aliases for each preview. A displayed queue counts as fully reviewed only if its size is consistent and every position and case appears once. This is a coverage count. It cannot establish that a controlled evaluation took place.

## Validation

The final runs passed 1,386 unit tests in 96 files, 26 build artifact tests and 31 browser tests, including the Firefox installation check. Total passes were 1,443. Two earlier full browser runs each had one timeout, first in zoom and later in cookie provenance. The standalone full rerun passed without changing test timeouts or skipping tests.

TypeScript, ESLint, the Chrome and Firefox builds, Firefox extension lint, release verification and the Git whitespace check passed. The permission and host-permission lists for both manifests matched the saved ZIP and Git HEAD. The release archives are in the parent folder with SHA256SUMS. The separate numbered backup is unchanged.

## Open acceptance work

- A real browser permission revocation while a reply is pending, private browsing across restarts and the full reset matrix with DevTools open and closed still need independent confirmation.
- No controlled reviewer trial, complete performance study, live application assessment, media benchmark or CLI replay benchmark was run for this review. The local tests cannot establish coverage or ranking quality.
- The settings review found no workflow for assigning project groups or running a deliberate blinded evaluation session. The review form records a decision but does not ask the user for a usefulness rating. The presence of sampling helpers does not establish that a delayed second review took place.
- There is no verified real-world evaluation or model promotion in this checkpoint. The existing model and scoring code were left unchanged.

## Submitted implementation inventory

- **A — Attribution, Isolation & Store Safety (`src/leads/store/lead-store.ts`, `tests/leads/navigation-reset.test.ts`)**
  - Enforces optional tab/generation/origin context validation in `updateLeadTriage` and `setVerdict` across direct store callers and worker message handlers.
  - Preserves reviewer triage, pins, and verdicts across unambiguous re-observations while enriching missing sanitized context without verdict/confidence inflation.
  - Added Plan A acceptance matrix tests for cross-origin shared-CDN assets, ambiguous masked identities, quota failure resilience, and back/forward generation isolation.

- **B — DOM Privacy Fail-Closed Isolation (`tests/background/dom-privacy.test.ts`)**
  - Added tests for permission denial and feature isolation. A denial before collection prevents reads. A denial after collection can prevent transmission only.

- **C — Ranked Queue Order, Status Filters & Keyboard Navigation (`src/leads/ranking/ranking.ts`, `src/leads/ranking/queue-view.ts`, `src/sidepanel/sidepanel.ts`, `src/sidepanel/sidepanel.html`, `tests/leads/queue-view-v5c.test.ts`)**
  - Added `Worker Priority` (default), `Severity`, and `Newest First` sort options while keeping pinned items first.
  - Added explicit `All` / `Active Only` / `Resolved` / `False Positive` filter and live counts.
  - Added material-change detection to session novelty checkpoints (`NEW` vs `CHANGED` badges), plain-English priority factor & discount breakdowns via `explainLeadPriority`, stable ID-anchored keyboard navigation (`j`/`k`, `Enter`/`o` expand, `r` preview with focus restoration + ARIA live status), and 30-queue ranking parity tests.

- **D — Media Budget Reservation, Ledger & Collector Resilience (`src/leads/media-contracts.ts`, `src/content/dom-collector.ts`, `src/leads/detectors/media-classifier.ts`, `src/background/leads-handler.ts`, `tests/leads/media-v5dg.test.ts`)**
  - Added complete `sourceLedger` accounting (`visited === invalid + unsupported + exactRepeat + budgetDrop + admitted`), `RESPONSE_LINK_RESERVATION` (64 slots), head/interior/tail timing sampling + `resourcetimingbufferfull` listener, bounded open Shadow DOM collection, allowlisted attribute mutation monitoring, 64-param query scan parity, local `expiryBucketHint` without exposing raw timestamps, and 10-permutation survival under 2,200+ distractors.

- **E — Offline Adversarial Lab & Stage Denominators (`src/leads/lab/v5e-suite.ts`, `tests/reporting/v5e-adversarial-lab.test.ts`)**
  - Added deterministic offline suite covering 96 attribution checks, 135 adversarial challenges (90 paired + 45 missing-evidence), 100 benign controls, 160 F1–F8 detector checks, 220 media classification/correlation cases, pinned SHA-256 corpus digest, and separate CLI/Panel/Media stage-loss ledgers.

- **F — Explanations, Chain Neighbor Caps, Exports & Case Review UI (`src/leads/explanation.ts`, `src/leads/chains/chains.ts`, `src/leads/export/export.ts`, `src/leads/export/har.ts`, `src/sidepanel/sidepanel.ts`, `tests/leads/v5f-review-export.test.ts`)**
  - Expanded curated rule explanations across F1–F8 plus `genericHypothesisExplanation` fallback while preserving strict `readExplanation` validation.
  - Enforced permutation-stable chain matching, origin/scope boundaries for `CH-006`, per-case 20-neighbor cap with omitted counts, local split/undo grouping in sidepanel, collapsible benign-first challenge checklist, bounded 20-event per-case timeline, sanitized case envelope SARIF/Markdown/JSON preview selector, formula-safe CSV export (`escapeFormulaCell`), and `importNavigationHar` preserving partial coverage with no fabricated A–F score.

- **G — Cross-Batch Media Evidence Reconciliation & Privacy Boundaries (`src/leads/store/media-store.ts`, `src/background/leads-handler.ts`, `src/background/index.ts`, `src/sidepanel/sidepanel.ts`)**
  - Reconciles cross-batch DOM/response observations in either arrival order while respecting user-detached relations (`detach_relation`), binds response hints by top-origin and document generation, clears hints cleanly on mode off and SPA cross-origin transitions, and separates conflicting image/document counts (`conflictingImageCount`).

- **H, I, J — Unified Schema Parity, Opt-in v3 Feature Snapshots & Challenger Evaluation (`scripts/ml/schema.json`, `scripts/ml/evaluate-ranked-queues.mjs`, `scripts/ml/challenger-lab.mjs`, `src/shared/reporting/feature-snapshot.ts`, `src/shared/reporting/disposition.ts`, `src/options/*`, `src/sidepanel/settings-full.ts`, `tests/reporting/v5i-feature-lifecycle.test.ts`, `tests/ml/v5hj-ml-eval.test.ts`)**
  - Single-source `scripts/ml/schema.json` enforced across trainer, corpus, and runtime feature extraction.
  - Double opt-in v3 pre-review feature snapshots, RAM-only `EphemeralSnapshotBuffer`, 180-day TTL + 2,000-row cap, 3 deterministic baselines, logistic regularization grid, ablations, and fail-closed promotion gates.

- **Completion Guide Follow-Through (`src/shared/reporting/study-session.ts`, `src/shared/reporting/usability-trial.ts`, `scripts/ml/verify-model-isolation.mjs`, `tests/e2e/browser-lifecycle-matrix.spec.ts`, `tests/perf/*`, `scripts/perf/summarize.mjs`, `docs/performance-results.md`)**
  - Added worker-owned Project Groups (`create_group`, `select_group`, `remove_assignment`, `group_impact`, `delete_group`) with non-origin random local IDs, unassigned cross-project exclusion, and per-preview ephemeral alias regeneration + cross-window preview invalidation.
  - Added Blinded Local Study controller and shared UI (`Idle` -> `Prepared` -> `Running` -> `Paused` -> `Finished`/`Cancelled`) with prewritten neutral tasks, hidden condition until post-finish reveal, unique-task completion validation, and optimistic revision conflict checks.
  - Upgraded the sidepanel dataset review form with a labelled usefulness radiogroup (`Useful`, `Not useful`, `Not rated`), single **Save review** action (preventing premature saves), omission-vs-`unrated` semantics, failed-write state retention + retry, and rated fraction reporting (`formatUsefulnessStats`).
  - Added **P1–P10** browser permission & lifecycle race coverage in Chromium (`tests/e2e/browser-lifecycle-matrix.spec.ts`), isolated model verification (`scripts/ml/verify-model-isolation.mjs`), paired usability block calculator (`evaluatePairedUsabilityTrial`), and W1–W8 benchmark suite (`tests/perf/lifecycle.spec.ts`, `scripts/perf/summarize.mjs`, `docs/performance-results.md`).
  - Single-source `scripts/ml/schema.json` enforced across trainer, corpus, and runtime feature extraction.
  - Double opt-in v3 pre-review feature snapshots (off by default; incognito/unreviewed discarded from `EphemeralSnapshotBuffer`; bounded 2,000-row / 180-day TTL with startup purge; historical vs v3 counts; anonymous `proj-*` group aliases; rank-band & 10% consistency sampling; usefulness rating).
  - Three comparable deterministic baselines, logistic regularization grid, feature-group ablations, full scorecard (`AP@10`, `NDCG@10`, selective coverage, Brier, P1 misses, per-family breakdown), and fail-closed promotion gates (ML remains shadow-only until `>= 20` held-out real user queues and `>= 500` labeled trials meet all gates).
