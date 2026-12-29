# ACULYX Expert Bug Hunter Upgrade Plan

**Revised:** 2026-12-09  
**Purpose:** A prioritized, project-specific roadmap for turning ACULYX into a high-trust bug bounty workbench.  
**Status as of 2026-12-13.** The original proposals below are retained for context. The attached V4 plan supersedes their priority order and ML thresholds.

The checkout now includes DevTools authorization before body access and worker revalidation before storage, local analyst dispositions with a 180-day lifetime, a sanitized navigation HAR, offline header replay, explanations for script request calls, generic assignments, debug signatures and media observations, and coverage counts for media dropped during collection. The media regression checks four late document and playlist references after 5,000 PNG or extensionless images through the final inventory. Findings and media cards provide a local Markdown preview. Aggregate media coverage is available in JSON, Markdown and SARIF. The replay benchmark checks seven synthetic inputs. The release check for Firefox includes an extension runtime test.

New false-positive triage and negative review annotations require a reason. The sidepanel saves it separately from the detector evidence. The optional review dataset also accepts media findings. For ML, only an explicit researcher disposition can enter the local dataset. Reviewing the model requires at least 500 adjudications, including at least 100 confirmed positives and 100 confirmed negatives across multiple families. Options shows the eligible counts. Uncertain reviews and test fixtures are excluded. A triage-state change does not supply a label. The current model stays in shadow mode.

Named-app and dated benign-site captures, a Burp import test, and target session isolation have no verification in this checkout. The response comparison and relationship index remain conditional on benchmark results and analyst feedback. See the [capability matrix](../CAPABILITY_MATRIX.md) and [benchmark coverage](../benchmark-gaps.md).

## Executive summary

ACULYX already has useful foundations: F1–F8 detectors, local scope controls, a separate Hunter build, safe default probe methods, local triage, sanitized exports, a text wordlist, a CLI HAR importer, and bounded passive media inventory. The previously reported SEC-003, dotenv, media-suffix, cookie-prefix, and CSP-bypass issues are already addressed in this checkout and covered by regression tests. Keep them as locked regression cases; do not schedule them as new fixes.

The highest-value gaps are workflow and validation:

1. Help researchers turn observations into safe, reproducible tests.
2. Add deliberate two-account/session comparison for authorization bugs.
3. Add a bounded catalog of high-yield endpoint checks with response signatures.
4. Track explicitly adjudicated local outcomes separately from triage and automatic verdicts.
5. Improve hunter interoperability.
6. Keep media focused on sensitive documents and access clues.
7. Keep ML advisory until it beats the current ranking on a real, fixed evaluation set.

## Current state and verified baseline

| Area | Current implementation | Upgrade implication |
|---|---|---|
| SEC-003 | Generic secret assignments, CamelCase keyword splitting, placeholder suppression, UUID/context handling, and bounded dotenv parsing are present. | Preserve tests; add edge cases only where a concrete miss remains. |
| Media suffixes | CSV, ENV, and LOG are classified; CSV currently shares the broad office class. | Fix taxonomy/report wording if useful; this is not an unknown-class defect. |
| Cookie prefixes | Prefix checks normalize case before matching. | Preserve regression coverage. |
| CSP bypass | CSP-009 uses csp_evaluator bypass data; an explicit test covers ajax.googleapis.com. | Preserve the test and periodically update the dependency/data. |
| Triage labels | Lead triageState exists; TriageStore offers unreviewed, needs-manual-verification, verified-by-researcher, not-reproducible, and not-a-finding annotations. | Use explicit dataset reviews for evaluation. Triage remains separate. |
| Active verification | Hunter currently has gated source-map, AWS/GCP bucket, and CORS verification. Generic Hunter probes are limited to GET, HEAD, and OPTIONS, with user confirmation, scope checks, rate limiting, bounded response handling, and a local ledger. | Add narrow check plans; do not turn it into an unbounded scanner. |
| Interoperability | Existing exports include JSON, Markdown, SARIF and a name-only text wordlist. CLI can import HAR for offline header analysis. | Add Burp/HAR and wordlist handoffs; do not claim these are absent today. |
| ML | Opt-in, shadow-only logistic model over 14 sanitized numeric features. Training corpus is synthetic-authored; the held-out fixture set has 20 rows and production generalization is explicitly unvalidated. | Keep it experimental. Use local triage signals and a small benchmark before trying more complex models. |
| Media | Passive, bounded inventory and correlation; no candidate fetches. Coverage reports overflow and unsupported sources. | Focus on sensitive document and access-control signals; avoid pixel-level ML or broad crawling. |

## Principles

- A detector produces a lead. A vulnerability claim needs evidence of unauthorized access or security impact.
- Separate passive observations, inferred risk, active reachability, authorization failure, sensitive content, and researcher-confirmed impact.
- Scope is checked in the background at dispatch time. Every active request is visible, bounded, confirmed, and logged locally.
- Support authenticated testing only through an explicit researcher-controlled session design. Do not silently read or reuse the browser’s ambient cookies.
- Keep secrets, session values, and captured sensitive response data local and short-lived. Never put them into ML features, analytics, or default exports.
- Make defaults useful and conservative: exact targets, small request caps, no redirects, no mutations, and a visible stop control.
- Prioritize high-yield authorization and endpoint workflows over broader media collection.

## Backlog and sizing

Sizing is rough relative effort for one experienced developer: XS = under a day; S = 1–2 days; M = 3–5 days; L = 1–2 weeks. Estimates exclude store review and live browser QA.

| Priority | Work item | Size | Depends on |
|---|---|---:|---|
| P0 | Lock known detector fixes and build a fixed local evaluation corpus | XS/S | None |
| P0 | Local triage-to-label workflow and lead feedback view | S/M | Existing Lead and TriageStore |
| P0 | Safe high-yield endpoint check catalog | M | Existing Hunter gates and scope engine |
| P0 | Two-profile authorization comparison design and lab prototype | L | Session isolation, explicit consent, response minimization |
| P1 | Burp/HAR/ffuf/Postman handoff formats | M | Export schema and redaction tests |
| P1 | Measure detector precision on pinned lab apps and benign fixtures | M | P0 corpus |
| P2 | Improve ML ranking only if local labels meet minimum evidence bar | S initially; M later | Local triage labels and P1 evaluation |
| P2 | Targeted sensitive-media improvements | S/M | Coverage metrics and media fixtures |
| P3 | Optional advanced correlation, broader sources, or local semantic models | L | Demonstrated need and performance budget |

P0 is deliberately user-visible: triage feedback, endpoint verification, and authorization comparison matter more to hunters than adding general governance infrastructure.

---

## P0.1 — Preserve current fixes and establish measurable detection targets

### Lock current regression behavior

Keep dedicated fixtures for:

- SEC-003 suppressing UUIDs in ordinary identifiers and template placeholders, recognizing actual secret-key CamelCase and dotenv assignments, and preserving raw-secret masking. Add a separate expectation for UUID-shaped values under a key named api_key, since that remains an intentional candidate and may need confidence tuning.
- CSV/ENV/LOG suffix classification, including MIME conflict cases. Consider a dedicated csv resource class so the UI does not label CSV as Office.
- Case-insensitive __Host-, __Secure-, __Http-, and __Host-Http- prefix checks.
- CSP-009 detection of ajax.googleapis.com and other curated bypass-prone hosts.

These cases are already present in source/tests. The task is to prevent regressions and add only evidence-backed missing cases.

### Fixed evaluation set

Build the first benchmark from the existing precision corpus, detector unit fixtures, and local-only vulnerable applications:

- Pin versions and known challenge/endpoint lists for OWASP Juice Shop and OWASP crAPI; add a local GraphQL lab if needed.
- Add 10–20 benign static/app routes as negative controls, captured locally and scrubbed of cookies, secrets, and personal data.
- Record the expected observation and detector outcome per case. Split by application/version, not randomly by row.
- Distinguish an informational lead from an actionable false positive. Count false actionable leads separately from harmless inventory findings.

### Initial release targets

Targets are for the fixed lab corpus, not claims about all live sites:

- 100% pass rate on the listed known-fix regression cases.
- Zero findings labeled confirmed from fixture-only heuristics or from a 2xx response alone.
- At least 90% recall on the predeclared browser-observable positive cases across pinned lab deployments; report each category separately.
- At most 5 false actionable leads per 100 benign route loads in the pinned benign set. An actionable false lead is a non-informational finding a reviewer labels not-a-finding.
- 100% of generated active requests in tests must be explicitly approved and in scope; zero requests to out-of-scope targets.
- Publish counts and misses alongside the targets. If a target is not met, do not hide it behind aggregate accuracy.

---

## P0.2 - Local triage and explicit reviews

The triage button and keyboard shortcut require a categorical reason before moving to false positive. Selecting a negative researcher annotation also asks for a reason. Neither workflow enrolls a lead in the optional review dataset.

Enable local review recording in Options to record an outcome on a lead or media card. Recording a different outcome corrects the existing entry. Remove it individually from the card or clear all reviews in Options. The 180-day retention applies to the optional dataset. Only confirmed and false-positive decisions count toward evaluation. Samples and uncertain reviews remain visible in the export as excluded and uncertain.

## P0.3 — Add a bounded high-yield endpoint check catalog

Current Hunter has generic read-only probes and specialized source-map, bucket, and CORS checks. Add opt-in, named checks rather than unrestricted brute force.

### First catalog

- **Common exposed files:** exact, configurable candidates such as /.git/HEAD, /.env, /openapi.json, /swagger.json. Use HEAD first when informative, then a separately approved bounded GET for signature validation.
- **Operational endpoints:** selected Actuator routes, separated by sensitivity. Never automatically retrieve or display environment/secret content; redact and truncate any explicitly approved response sample.
- **GraphQL:** detect endpoint and schema clues passively, then offer a one-shot introspection check with a fixed read-only query. If POST is required, enable POST only for this exact operation and show the full request before confirmation. Do not expose arbitrary mutation support.
- **Dangling-host candidates:** correlate observed DNS/host clues with a maintained provider fingerprint list and safe HTTP response signatures. Do not attempt to claim a resource or report takeover solely from a generic error page. If reliable DNS evidence is unavailable in the browser, let the user import it or use an explicitly invoked local CLI workflow.

### Safety contract

- Per-program scope profile, per-target permission, user-selected check list, and a final background recheck immediately before sending.
- Defaults: maximum 10 requests per origin per run, at most 1 request per second, redirects manual, timeout 10 seconds, bounded body sample, and a visible cancel/stop button.
- GET/HEAD/OPTIONS only, except the single fixed GraphQL introspection POST described above.
- No brute-force wordlists or recursive discovery in the browser. Provide candidates from observed routes and a small curated list.
- Record exact request method, target, request fingerprint, confirmation, scope version, status, and response signature in the local ledger.
- Classify outcomes as found, not found, blocked, signature mismatch, or inconclusive. A 200/403/404 alone is not a vulnerability.

**Acceptance:** tests cover every method/path, scope boundary, redirect, cap, cancellation, and response signature. No requests are issued without confirmation; no test can produce an out-of-scope network attempt.

---

## P0.4 — Support account-aware authorization testing

The prior plan’s blanket “no cookies or ambient credentials” wording is too restrictive for IDOR and broken access control. Add a deliberate user-supplied session workflow without silently borrowing the browser’s authenticated state.

### Prototype

- Two named profiles, Account A and Account B, plus optional anonymous mode.
- Researcher pastes a cookie/header set or imports a sanitized request. Keep credentials in volatile memory only, isolated per profile and target origin; never persist, include in triage, or place in the ML dataset.
- Show exactly which request will be sent with each profile. Default to the same observed GET request and compare response status, selected headers, normalized length, and a locally computed redacted structural diff.
- Do not show full response bodies by default. Provide a short-lived, explicit reveal for manual review with copy/export disabled by default.
- Start read-only. Any state-changing request requires a separate future design and confirmation. No ambient browser cookie reading.
- Enforce exact scope and program policy per request, profile-specific rate limits, no automatic redirects, no cross-origin credential forwarding, cancel, and clear-session controls.

### Lab validation

Use two test accounts against pinned Juice Shop/crAPI scenarios with known ownership/access boundaries. Test A-own object, B-own object, cross-account object, anonymous, same-user control, missing object, and non-existent object. The output is an authorization comparison lead, not an automatic confirmed IDOR.

**Acceptance:** credentials never enter persistent storage, logs, exports, screenshots, or ML features; comparison is reproducible; the lab detects known cross-account access cases and does not flag equivalent public/same-account controls as actionable.

---

## P1 — Make hunter handoffs useful

Keep existing JSON/Markdown/SARIF and name-only wordlist. Add formats used downstream, with safe defaults:

1. **ffuf-compatible URL/path and parameter-name wordlists** from observed assets only; separate path candidates from parameter names and deduplicate.
2. **Burp-compatible sitemap/issue XML or sanitized HAR export** for selected observations. HAR can contain secrets; make export selection explicit, redact Cookie, Authorization, Set-Cookie, query values, and response bodies by default, and warn when the user opts to include sensitive data.
3. **Postman collection** for selected observed endpoints with methods and non-secret parameter names only. No session headers or values by default.
4. **Nuclei starter template** only as an optional draft for a researcher-selected, verified finding. Mark it as a template draft requiring review; never auto-run or emit broad fuzzing templates.

Prefer building and testing one format at a time. Include round-trip/parser fixtures and import/export privacy checks.

**Acceptance:** an export identifies which values were omitted/redacted, includes no canaries or session values in default mode, and can be imported by the target tool’s supported format.

---

## P2 — Keep ML practical and evidence-led

### What “better” means here

The current model ranks leads from 14 numeric metadata features; it does not inspect code and does not decide whether a vulnerability exists. Do not replace it with a large code LLM. Better labels and better evaluation matter more than model size.

### Lightweight path

1. Keep synthetic corpus rows for plumbing/regression only.
2. Use only eligible, explicitly reviewed local outcomes from P0.2.
3. Compare the current logistic model against the existing deterministic ranking on the same unseen-by-rule cases.
4. Test only a small calibrated logistic model first. Consider a compact tree model only if enough labeled examples show non-linear errors that the logistic model cannot address.
5. Preserve abstention and shadow-only behavior. ML never changes scope, verdict, severity, active request choice, or confirmation.
6. Persist only the versioned model artifact and a reproducible local evaluation report; do not persist raw examples in the extension build.

### Promotion gate

Review evaluation readiness after 500 eligible decisions, including at least 100 confirmed and 100 false-positive outcomes across two or more families. Before changing the model, compare with a deterministic baseline on grouped held-out data. Reaching the review threshold alone does not establish model quality.

Promote from shadow only if, on that held-out set, the model improves precision@20 by at least 15% relative to deterministic ranking while recall falls by no more than 5 percentage points; report raw counts and a confidence interval. If the sample gate is not reached, keep the feature experimental and do not delay higher-yield work.

**Acceptance:** a reproducible script trains and evaluates from redacted labels; artifact validation and deterministic fallback still pass; no model output can alter a security decision.

---

## P2 — Make media useful for sensitive exposure cases

Media stays below authorization testing and high-yield endpoint checks. Keep it passive by default and avoid broad image surveillance.

### Focus the feature

Prioritize:

1. Sensitive documents and data exports: PDF, spreadsheet/CSV, office documents, archives, logs/config files.
2. Signed/tokenized media URLs: report provider family and expiry bucket after redaction; never claim exposure based only on a signature.
3. Original/master/download versus thumbnail/poster variants only when both references were observed.
4. Captions/transcripts, HLS/DASH manifests, and associated sidecars that may carry sensitive content or reveal private streams.
5. Cache and CDN metadata only as contextual clues; do not infer confidentiality from public cache headers alone.
6. Fix taxonomy/reporting clarity, including CSV as a distinct class if the schema can be versioned safely.

### Coverage and verification

- Show observed source, limits, overflow, unsupported CSS/closed shadow DOM, and unavailable cross-origin timing fields.
- Add CSS URL and dynamic/open shadow DOM discovery only after measuring missed high-value assets and CPU cost.
- Keep media bodies unread by default. If a researcher validates an observed URL in Hunter, use explicit scope and confirmation, no cookies by default, no redirects, small response caps, and a redacted preview.
- A reachable asset is not automatically a leak. Require evidence that it is sensitive and outside the intended access policy before upgrading confidence.

### Media success criteria

- At least 95% detection on a fixed media fixture set for supported classes, MIME/suffix conflicts, signed URL families, and observed rendition pairs.
- Zero false confirmed exposures in fixtures; all media leads without access evidence remain unconfirmed.
- At most 3 actionable false leads per 100 benign fixture references, with raw TP/FP/FN counts published.
- No increase beyond a measured 5% page-collection CPU budget on the fixed large-page fixture; incomplete collection must be visible.

---

## P3 — Release and validation gates

- Run unit, integration, artifact, and browser E2E coverage for Chrome and Firefox.
- Test permission revocation, incognito, navigation races, late DevTools opening, large DOMs, request caps, and stop/cancel behavior.
- Verify every package: standard builds must not inherit Hunter-only host permissions or CSP.
- Keep a short release dashboard: detection recall by category, actionable false leads per 100 routes, scan CPU/memory, active request count, and unresolved known misses.
- Manually test with pinned local vulnerable apps only. Do not use public demo instances as automated test targets.

## Suggested delivery order

1. **Week 1 — Regression lock and quick productivity wins (XS–M):** keep the known detector fixes green; wire local triage summaries and experiment export; improve ffuf wordlist export.
2. **Weeks 2–3 — Scoped active checks (M):** add exact-path templates, response signatures, GraphQL introspection, and a tested request ledger.
3. **Weeks 3–5 — Authorization comparison prototype (L):** add volatile Account A/B profiles and validate against local lab cases.
4. **Weeks 5–6 — Integrations and benchmark (M):** add sanitized Burp/HAR/Postman handoff one at a time; pin the lab and benign fixture corpus and measure targets.
5. **After enough labels — ML (S/M):** run the lightweight ranking comparison; keep shadow-only if sample or target gates fail.
6. **After high-yield work — Media (S/M):** focus on sensitive documents, manifests, token clues, and evidence-rich media validation.

The week ranges are sequencing estimates, not commitments; prioritize P0 items by the stated size and dependencies.

## Project touchpoints

- Known detector regressions: [detectors.test.ts](../../tests/leads/detectors.test.ts), [media-detection.test.ts](../../tests/leads/media-detection.test.ts), [cookies.test.ts](../../tests/rules/cookies.test.ts), [engine.test.ts](../../tests/rules/engine.test.ts)
- Existing labeled corpus: [precision-corpus.test.ts](../../tests/rules/precision-corpus.test.ts)
- Lead triage and annotations: [lead-store.ts](../../src/leads/store/lead-store.ts), [triage-store.ts](../../src/shared/reporting/triage-store.ts), [sidepanel.ts](../../src/sidepanel/sidepanel.ts)
- Active verification: [active.ts](../../src/leads/verify/active.ts), [hunter.ts](../../src/leads/hunter/hunter.ts)
- Existing exports and HAR input: [export.ts](../../src/leads/export/export.ts), [cli.ts](../../src/cli.ts)
- Media: [dom-collector.ts](../../src/content/dom-collector.ts), [media-classifier.ts](../../src/leads/detectors/media-classifier.ts), [media-correlation.ts](../../src/leads/detectors/media-correlation.ts), [media-store.ts](../../src/leads/store/media-store.ts)
- ML: [features.ts](../../src/leads/ml/features.ts), [inference.ts](../../src/leads/ml/inference.ts), [corpus.mjs](../../scripts/ml/corpus.mjs), [train-review-priority.mjs](../../scripts/ml/train-review-priority.mjs)
- Hunter safety tests: [hunter-gate.test.ts](../../tests/leads/hunter-gate.test.ts), [verify.test.ts](../../tests/leads/verify.test.ts)

## References

- OWASP Juice Shop is a deliberately vulnerable training application and security-tool test target: <https://owasp.org/projects/juice-shop>
- OWASP crAPI is deliberately vulnerable and intended for safe local API-security training: <https://github.com/OWASP/crAPI>
- PortSwigger documents XML issue export and Burp sitemap XML export: <https://portswigger.net/burp/documentation/desktop/running-scans/reporting/report-settings> and <https://portswigger.net/burp/documentation/desktop/tools/target/site-map/workflow-tools>
- PrimeVul describes grouped/chronological evaluation and dataset-quality pitfalls for code vulnerability detection; this is a caution, not a direct training corpus for ACULYX lead ranking: <https://arxiv.org/abs/2403.18624>
