# ACULYX V5 upgrade plan

**December 13, 2026 | Design proposal | ACULYX 2.0.6 working tree based on 3a481cf**

V5 names this roadmap. The checkout includes uncommitted V4 work beyond that commit. No release bump or model promotion is implied. This document complements the [V4 roadmap](EXPERT_BUG_HUNTER_UPGRADE_PLAN.md), [capability matrix](../CAPABILITY_MATRIX.md) and [benchmark notes](../benchmark-gaps.md).

**Start with the person reviewing the first ten results.** They should see which observation belongs to this page, why it is worth reviewing, what would disprove it and what they can safely put in a report. Fix three problems first. Identical masked evidence can merge across origins in the store. The panel discards the worker's ranking. Duplicate media references can exhaust the collector before a document appears. A better classifier alone would leave all three problems in place.

[Delivery order](#1-decisions-and-delivery-order) | [Architecture](#2-what-the-current-system-actually-does) | [P0 fixes](#3-p0-findings-and-precise-fixes) | [Adversarial cases](#4-adversarial-review-for-expert-hunters) | [Media](#5-media-and-documents-from-a-tiny-clue-to-an-honest-conclusion) | [ML](#6-ml-strategy-for-a-better-review-queue) | [Release checks](#7-measurement-and-release-checklist)

## 1. Decisions and delivery order

The main outcome is **distinct, correctly attributed, analyst-confirmed cases per 30 minutes** on matched, fully labelled review tasks. Count a root cause once. A different URL, a second sensor or another rendition earns no extra credit. Measure false reports and missed priority cases alongside speed. Keep the header hygiene grade, lead priority, impact evidence and analyst decision separate.

| Order | Work item | Engineer-days | Depends on | Exit test or visible result |
| --- | --- | ---: | --- | --- |
| P0 A | Isolate lead identity, attribution and actions | 3-4 | None | Two origins and two tabs cannot inherit each other's evidence or decisions |
| P0 B | Fail closed before DOM reads and bind asynchronous results to the current document | 2-4 | None | No read, send, write or render on denial or stale approval |
| P0 C | Fix ranked order, New Only and review state | 2-3 | A | Display, keyboard selection and ordered preview agree on the same ten IDs |
| P0 D | Protect late documents from duplicate and timing floods | 3-5 | B | The two reproduced late-PDF failures pass within existing limits |
| P1 E | Build the offline adversarial case suite and report stage losses | 4-6 | A, B | Stable case IDs and separate CLI, panel and media denominators |
| P1 F | Add case review, counterevidence and export preview | 4-6 | C, E | One report per cause, with a visible evidence gap and an accurate source |
| P1 G | Correct media attribution, privacy and input coverage | 5-8 | D, E | Ambiguous matches remain unknown and the coverage ledger reconciles |
| P1 H | Repair ML evaluation and decide whether to collect feature snapshots | 2-4 | C, E | Runtime parity and three credible baselines, including the actual UI |
| P2 I | Add opt-in, local feature snapshots and evaluation tooling | 4-6 | H, privacy tests | Historic reviews stay usable and new rows reproduce the pre-review features |
| P2 J | Compare challengers on eligible real reviews | 3-5 | I and sample gates | Publish a comparison even if the deterministic order wins |
| Release | Browser, performance, compatibility and package checks | 2-3 | Each candidate cut | Reproducible archives and explicit unmeasured areas |

Estimated effort for one engineer is **10-16 days** for A-D and **15-24 days** for E-H. Budget **7-11** additional days for I-J only if justified. Data collection, external compatibility testing and review time are outside these estimates. Release checks cost 2-3 days per cut. Ship A-D independently of the ML timeline. The first demonstration should show the two isolated origins, the corrected queue and the recovered PDF side by side.

### How evidence is marked

- **Reproduced** means a local synthetic input was passed to the checked-out code, or a checked-in benchmark was rerun. A unit-level reproduction establishes behavior at that boundary only.
- **Code observation** means a specific branch was inspected. Add a failing integration test before claiming a browser-level effect.
- **Proposed** covers every future target, interface, duration and corpus size. No production accuracy, data leak or third-party product compatibility is inferred from a fixture.

## 2. What the current system actually does

| Layer | Existing behavior worth keeping | Consequence for the upgrade |
| --- | --- | --- |
| [Capture policy](../../src/background/capture-policy.ts) and [worker](../../src/background/index.ts) | Settings, grants, incognito checks, scope and generation handling. Lead Radar and media have separate switches. | An admission decision must precede collection and survive a second check before use. |
| [DOM collector](../../src/content/dom-collector.ts), [page hooks](../../src/content/main-world-hooks.ts) and [DevTools](../../src/devtools/capture.ts) | Different sensors carry different levels of trust. DevTools has a pre-read check and bounded panel retention. | Keep the sensor on each observation. Page-supplied data cannot certify itself. |
| [Header engine](../../src/rules/engine.ts), [auth diff](../../src/rules/auth-diff.ts) and [lead handler](../../src/background/leads-handler.ts) | Navigation posture, cookie-transition deltas and F1-F8 leads have different evidence. | A cookie transition indicates a possible state change. It cannot establish identity, ownership or a policy violation. |
| [Store](../../src/leads/store/lead-store.ts), [chains](../../src/leads/chains/chains.ts), [passive assessment](../../src/leads/verify/passive.ts) and [ranking](../../src/leads/ranking/ranking.ts) | Sanitization, bounded per-origin retention, associations, verdicts and recomputed priority. | Keep these stages separate. Attribution errors propagate into every downstream stage. |
| [Sidepanel](../../src/sidepanel/sidepanel.ts) and [reports](../../src/leads/export/export.ts) | Triage, pins, annotations, evidence details, local previews and several export formats. | Reuse these surfaces. A new dashboard will not fix inconsistent sorting or mistaken attribution. |
| [Review dataset](../../src/shared/reporting/disposition.ts) and [shadow inference](../../src/leads/ml/inference.ts) | Explicit opt-in, bounded local records, artifact checks and a deterministic fallback. | A review count and a reproducible training set answer different questions. |

Keep the existing P0b fixtures for UUID context, templates, identifier constants, assignment syntax, paired evidence, script calls, cookie prefixes and CSP behavior. Keep CSV, dotenv and log classification covered. Verify fixture counts via [CI](../../.github/workflows/ci.yml) and the [precision corpus](../../tests/rules/precision-corpus.test.ts). Reopen an old item only with a failing example. The current high-value work is in how observations are admitted, combined, displayed and measured.

## 3. P0 findings and precise fixes

### A. Keep unrelated evidence separate

**Reproduced at the store boundary.** Using a fresh LeadStore without browser storage, insert two synthetic F2 leads with different IDs, origins and tabs, the same END-001 rule, the same relative location and the same preview. Both insertions return the first ID. The second origin has zero rows and its tab lookup includes the first origin. The global dedup key in `computeDedupKey` uses rule, masked location and preview. It omits origin. This test does not establish how often production detectors produce such inputs.

**Reproduced separately.** Insert 200 distinct same-origin items, refresh item 0 and add item 200. Item 0 is evicted. The update path changes timestamp without moving the item and overflow uses `shift()`. The comment calls this LRU. Choose explicit recency semantics and test them.

1. Partition the index by browser-validated source origin and browsing context. Record the observed resource origin separately. Include family, rule and a typed, sanitized location fingerprint. Treat equality after masking as possible ambiguity. Preserve independent observations when identity cannot be resolved. Never restore raw values to improve uniqueness.
2. Give the worker ownership of internal IDs. Handle two different records presenting the same incoming ID. Separate document membership from origin history. Return current-document results by default, with a labelled history view. Require a valid document association for mutable actions. A shared resource reference is allowed when the declaring page is known.
3. Deduplicate repeated observations within the partition. Keep first and last seen, bounded counts by sensor and the strongest supported evidence with its source. Avoid manufacturing a stronger verdict by taking unrelated maxima. Preserve reviewer decisions only for unambiguous matches.
4. On refresh move the retained item to the recent end. On eviction prune tab and generation indexes, pending evidence and review references. Keep the 200-per-origin limit. Show an eviction counter, including for pins. A pin is a preference, never an unlimited retention grant.
5. Version the session payload. Rebuild indexes on load, validate associations and quarantine ambiguous legacy entries from current-tab views. Avoid relinking a review on a partial key. If migration fails, clear the incompatible session cache with a local notice and preserve independent settings and review data.

**Acceptance.** Cover equal relative paths across origins, two tabs on one origin, two top pages legitimately citing one CDN asset, reused IDs, same-origin reload, back/forward, restored session, quota failure and concurrent pin/eviction. Force each order of arrival. Require zero wrong-context attachments, lost independent observations or mutations to unrelated records. Prove the result in [store boundary tests](../../tests/leads/leads-boundary.test.ts) and [browser navigation tests](../../tests/e2e/navigation-reset.spec.ts).

### B. Deny before reading the DOM

**Code observation.** In `performCollection`, malformed replies, a rejected gate request and an unavailable messaging API can fall back to `dispatchDomCollection(true, true)`. The worker rechecks admission on receipt. That later check cannot undo a local scan. The DOM payload carries document and route counters, while the worker's separate generation comparison depends on `message.generation`. Verify the full exchange across worker restarts. Do not infer that denied data was persisted.

- Return denied until settings and grants are ready. Require a typed gate response with independent booleans, a worker-issued document binding, revision and short validity. Reject mismatched replies, exceptions, timeouts and revoked grants. Retry on a fresh lifecycle event with a bounded backoff. Never retry a rejected payload.
- Snapshot the document and route before awaiting the gate. Resolve the current revision again before collecting, sending, ingesting and publishing after any await. On route changes invalidate pending work once. Check the interaction of popstate, hashchange and the separate href comparison. Use browser context over page claims.
- Add spies around DOM selectors, timing reads, IPC data messages, stores and panel updates. A gate request itself is allowed. For denied cases all five data counters must be zero. Exercise lead-only and media-only states with the other collector replaced by a throwing stub. Repeat the reset and revoke races with DevTools open and closed.
- Preserve the existing S4 pre-body restrictions, including policy revisions, private tabs and the distinction between all-sites permission and a configured profile. Extend [monitoring-off tests](../../tests/background/monitoring-off-collection.test.ts), [DevTools tests](../../tests/devtools-capture.test.ts) and the [DOM E2E test](../../tests/e2e/dom-collector.spec.ts).

### C. Make the review order real

**Reproduced in the ranker, confirmed by comparator inspection.** A synthetic observed, confirmed, in-scope medium item scored **60**. A critical whisper with unknown scope and an uncertain verdict scored **3**. The unpinned panel comparator puts critical before medium by potential, then uses timestamp. The worker ranks by potential, evidence tier, scope, novelty, chain membership and verdict. Its output order is lost. The New Only branch currently excludes pinned items. Pin state does not record whether anything is new.

- Give the default queue one shared comparator. Keep pinned items in a separate section, open eligible rows in descending worker priority, then last material change and stable internal ID. Offer severity and recency as named alternative sorts. Put resolved and false-positive rows behind an explicit filter and show counts. Preserve stable keyboard focus by ID when the list changes.
- Define new as first observed since a user-set checkpoint in this scope. Preserve the checkpoint only for the session by default. Define changed as a material change to the evidence, scope or assessment. Repeats update last seen only. A pin leaves novelty unchanged. If checkpoint data is missing, say so.
- Expose the priority factors in plain language, including discounts. A higher position never increases certainty. Keep the separate media list, with a link from a related case. Verify the actual displayed IDs, shortcut selection, preview and exported subset on 30 fixed queues with ties, pins, history and sparse states.

## 4. Adversarial review for expert hunters

Use an attacker's question to define each test. What would have to be true for this observation to matter, and could the exact same evidence have an innocent explanation? The proposed lab supplies fictional policy records, synthetic observations, seeded failures and repaired controls. It runs offline or against the project's isolated test UI. It takes no external targets, credentials, arbitrary requests or replayable sessions. The shipped extension stays within existing permissions.

### Paired challenge library

| Impact hypothesis | Faulty fixture and matched control | Required conclusion and disconfirming evidence |
| --- | --- | --- |
| An audience boundary failed | Two fictional roles, an object owner and an explicit access matrix. A fixture log records a forbidden grant. The control is a shared item with the same display text. | Only the first violates the fixture policy. Without owner and policy facts, return unknown. A different response size is insufficient. |
| A protected document crossed a viewer boundary | Synthetic delivery receipt for a restricted document under a disallowed audience, versus a public brochure with identical MIME and size. | Attribute the policy mismatch to the receipt in the lab. The ordinary media card reports a reference. |
| Private data survived a state change | A before/after fixture includes a private marker associated with the wrong fictional viewer. The control contains only identical public navigation chrome. | Require a labelled private marker and an independent expected policy. Cookie rotation or a stable template cannot prove impact. |
| A business action bypassed a required step | A fictional workflow event log records an invalid transition versus a permitted administrative override. | Validate transitions against the supplied state table. Missing events produce incomplete evidence. |
| Browser and server evidence disagree | Page-controlled event claims success while a trusted synthetic policy event records denial. Reverse event arrival order. | Preserve the disagreement. The page signal alone cannot promote a verdict or rewrite scope. |
| A high-severity-looking signal is benign | Mock assignment, debug tutorial and inert request example paired with labelled deployment mistakes. | Preserve the observed fact, identify the confounder and require independent confirmation of impact. Never use a candidate credential. |
| A relationship is spurious | Independent sample pages share tags, a hostname suffix or a generic filename. The control provides a genuine common fixture object. | Reject unsupported joins. The established relation may explain grouping, never independently confirm impact. |
| An observation is duplicated or stale | Two sensors describe one event. A new document reuses the label, then an old callback arrives. | One case for the original event, no transfer of labels or evidence to the new document. |
| A report misleads its recipient | The same fixture is rendered after truncation, filtering, partial HAR import and label removal. | Keep provenance, missing coverage and uncertainty visible. Never turn missing data into a clean result. |

**Concrete case card for the lab**

> **Document audience mismatch, fixture R-014**  
> A synthetic receipt links object D7 and viewer group B. The supplied policy permits only group A.  
> Policy revision 3 contains no sharing exception.  
> One restricted synthetic document was delivered outside its intended group in this fixture.  
> Production policy, document contents and real exposure remain unknown.  
> In the retest, the repaired fixture records denial for B and unchanged access for A. Remove the policy file and the conclusion must revert to unknown.

The policy oracle lives in the test harness. Never feed labels, fixture IDs, expected outcomes or the answer key to detectors or ranking. When two inputs are observationally identical but their ground truth differs, reward abstention and record a sensor limitation. This is essential for authorization and business-logic questions.

### F. Make case review faster

1. **Inbox.** Show scope, evidence source, likely impact if true, strongest contradictory fact and the next missing observation. One keystroke expands details, one opens the redacted preview. Keep explicit confirmation for destructive decisions. Preserve focus after classification and announce status changes for keyboard and screen-reader users.
2. **Evidence timeline.** Keep source, document, sequence, confidence and reason for every material change. Distinguish directly observed facts, page claims, analyst notes and imported summaries. Bound to 20 events per case with a truncation count. Default to session lifetime. Honor deletion and reset across all derived views.
3. **Challenge the hypothesis.** Show the strongest benign explanation first. Offer a local checklist for intended audience, owner policy, control result, remaining uncertainty and retest. Missing items are visibly unknown. No automatic action against a site. Make it easy to split a mistaken group and to undo a merge.
4. **Case grouping.** Start with a bounded map of case IDs to observation IDs. Check common document context, evidence type, role and chronology. The current chain matcher chooses the first distinct member per need, uses a hand-written suffix heuristic for some groups and allows some groups without an origin constraint. Test permutation stability and shared hosting. Use exact origin by default and explicit validated ownership for broader grouping. Require a reason for every link. Cap at 20 neighbors and show omitted edges.
5. **Explain and export.** Extend the [canonical explanation registry](../../src/leads/explanation.ts) beyond its current ten rule IDs. Cover every high-priority rule that actually emits in the fixture set, measured against emitted IDs. Unknown versions fall back to a generic fact and uncertainty statement. Emit a Markdown case, JSON case envelope and SARIF mapping from the same sanitized model. Preserve the existing JSON array format for existing users.

**Report template.** Use title, affected component alias, observed behavior, expected policy and source, minimal sanitized evidence, control, impact and its limits, duplicate references, remediation owner and retest result. Mark analyst assertions as such. A report can be saved with gaps. The UI must never silently label a draft as verified. Exclude internal IDs that link browsing sessions, exact private times, raw URLs, tokens, usernames and page excerpts by default. Preview exactly what will be copied or saved.

**Interoperability.** Keep the [navigation HAR](../../src/leads/export/har.ts) deliberately partial. It uses synthetic locations and omits unsupported hops. Reimport must preserve the partial-coverage marker and unavailable score. Separate this from [CLI input](../../src/cli.ts) and fully labelled benchmark fixtures. Test schema, round-trip redaction, malformed data, duplicate headers, Unicode, markup and spreadsheet formula cells. Existing name/path exports deserve an explicit privacy preview. A future third-party report import earns a compatibility label only after a pinned product version accepts a harmless sample with the expected field mapping. Burp compatibility remains unverified. No automated execution handoff is proposed.

## 5. Media and documents, from a tiny clue to an honest conclusion

Follow a single reference through [collection](../../src/content/dom-collector.ts), [response metadata](../../src/background/capture.ts), [classification](../../src/leads/detectors/media-classifier.ts), [correlation](../../src/leads/detectors/media-correlation.ts), [inventory](../../src/leads/store/media-store.ts) and report generation. Track the first stage at which evidence is lost. The right unit is the unique reference or related document group, with an explicit record of ambiguity.

### What failed in local experiments

The following are collector-level measurements with mock elements and timing entries under `fixture.invalid`. They test input handling without loading any resource. They do not establish a live-site exposure.

| Input | Observed behavior | Planned regression |
| --- | --- | --- |
| 5,000 PNGs or extensionless images and four late references | Existing benchmark passed for both. All four survived. | Preserve the existing case end to end. |
| 2,000 identical audio anchors and a final PDF | 2,001 attempts, 2,000 admitted, one unique admitted URL, PDF absent | Collapse redundant work at admission. Retain both distinct references. |
| 2,000 identical PNG timing entries and a final PDF timing entry | 400 admitted, 1,601 dropped, PDF absent. The timing list is sliced before image admission. | Process bounded head and tail samples, report unsampled positions and retain the final document. |
| A bare extensionless anchor with only a format hint for PDF | Omitted by the ordinary anchor filter | If supported, record a weak declared format with uncertain resource class. Require an independent clue for promotion. |
| A synthetic 3,600-second expiry value | Direct classifier produced short. Collector then classifier produced unknown because the value was masked. | Compute a coarse duration category at the source or keep unknown. Never forward the original value. |
| Two document URLs differing only by an opaque query value | Same identity and variant hash | Show grouped observations and unresolved multiplicity. Never assert one unique file or two distinct files. |
| A synthetic sensitive key after 48 ordinary keys | The collector truncates at 48, the classifier reads up to 64, and the later clue was absent. | Align budgets and report partial analysis. An incomplete scan cannot assert no sensitive key. |
| A harmless marker in a path component and a query key | Both names survived the collector's message representation. The query value was masked. | Test the message boundary separately from final export. Limit names and suppress identifying paths before IPC. |

### D. Protect scarce admission budget

The [current contract](../../src/leads/media-contracts.ts) permits 2,000 raw items per document, 400 image work items and 500 retained rows. Retention quotas are 150 documents, 125 manifests/sidecars, 100 audio/video, 75 images and 50 other. Config and archive classifications compete in other. There are also 500 hints per tab and up to 64 promoted Link candidates per document in the worker. Sorting after collection cannot rescue a missing item.

1. Count input visits separately from expensive work and transport. Cap visits and elapsed work as well as output. Replace repeated full-array conversions with bounded iteration where possible. Count unvisited regions as unknown when exact size is unavailable.
2. Before classification collapse exact repetitions **within the same source and context**, using the already minimized representation, declaration kind, group and MIME category. Preserve a bounded occurrence count. A newly observed response, conflicting MIME or different relation must still update the evidence. Avoid a global set of raw URLs.
3. Within the existing 2,000-work budget, test a reservation of 200 slots for document and metadata evidence and 64 for response declarations, with unused capacity released at the end. Keep the 400 image ceiling. Compare against round-robin source admission on the same fixture orderings. Select the simplest policy that passes both survival and latency gates.
4. Use bounded timing samples from both ends plus a deterministic interior sample. Prefer deltas for subsequent batches. A 250-entry count is currently a heuristic. Track an actual buffer-full event separately and never clear or resize the page's buffer. Label sampling gaps. Do not imply that every unseen resource was inspected.
5. Stop rescanning unchanged groups on every mutation. Observe a small allowlist of relevant attribute changes alongside inserted elements, coalesce updates, invalidate stale batches and preserve the cumulative document budget across route changes. Test repeated mounts, a route-only transition, element reuse and an update during a disabled interval.
6. Test early, middle and late placement with 10 deterministic permutations per fixture. Require all protected references in the defined bounded stress set to survive to inventory and export. For intentionally unobservable inputs require a visible gap. Reject any change that silently increases the document cap.

### G. Raise coverage without collecting private content

| Priority | Gap | Design and negative control |
| --- | --- | --- |
| 1 | Conflicting response hints | The tab map uses sanitized URL keys. Test concurrent, reversed and repeated responses with the same masked path. Bind hints to document and observation lifetime, preserve ambiguity on collisions, and invalidate old routes. A response for one item cannot upgrade its neighbor. |
| 1 | Late or missing metadata | Correlation currently receives the current batch. Maintain bounded pending evidence for the active document and reconcile both arrival orders. Keep a declaration if metadata never arrives. Compare to a deliberately unrelated response. |
| 1 | Broad image suppression | Keep decorative images collapsed. Show a separate review count when an image has independent conflicting document evidence. A filename or size alone cannot establish sensitivity. |
| 1 | Downloads, previews and captions | Distinguish attachment metadata, preview, poster, transcript, sidecar, playlist and rendition. Keep declared associations stronger than shared names. Report the source of a relationship and allow it to be removed. Verify multilingual filenames, generic binary MIME, missing extensions and partial responses. |
| 2 | Small and transient clues | Test a 1-pixel decorative image, empty body metadata, inline placeholder, short caption, dynamically replaced source, delayed srcset selection, nested metadata and a short-lived reference. Use only observations already available to the page and browser. File size is a weak descriptor. |
| 2 | New source proposals | Evaluate open shadow-root declarations and bounded inline style metadata in isolated fixtures only after privacy and performance gates. Record unsupported or inaccessible sources. Keep closed roots, cross-origin frame contents, external stylesheets, browser caches and IndexedDB outside coverage. |
| 2 | Overloaded classes | Test separating tabular exports, configuration and logs from generic office/other buckets. Require a versioned mapping for existing saved filters, quota accounting and ML features. Ambiguous cases stay unknown. |

**Minimization contract.** Derive allowlisted enums at collection time for source, suffix, signed-family clue, duration category, representation, content type and relation. Prefer an unknown enum over sending arbitrary query names, DOM attribute names, filenames or paths. Resolve permitted scope using a trusted boundary. If a safe match is impossible, report unjoined evidence. Use short-lived, document-local opaque references for association. A digest of a predictable private identifier is still linkable. Keep the [seven-day dismissal behavior](../../src/leads/media-contracts.ts) separate from document evidence and review data. No new resource requests, body reads, URL reconstruction or access checks.

**Evidence states.** Show declared, timing observed, response metadata observed, relation inferred and conflicting evidence as independent badges. A timing record does not prove delivery. A response code does not prove private content or audience. Access remains unchecked. Show why a match might be public, stale, intentionally shared or a placeholder. Present the original observation beside later evidence without upgrading all members of a group.

**Coverage ledger.** For each source and generation count visited, invalid, unsupported, exact repeat, budget drop and admitted. Each visited event gets one terminal outcome at that stage. Track worker rejects, duplicate merges, new IDs, evictions and final retained count separately. Hidden by filter and dismissed are presentation counts. Never add overlapping counters into one loss total. Show a small persistent incomplete badge, expand to reason and count, and include the same totals in exported coverage even when the list is filtered.

## 6. ML strategy for a better review queue

### Current model audit

I ran `runPipeline({ writeOutputs: false })` from the [trainer](../../scripts/ml/train-review-priority.mjs) and compared the complete artifact with the [shipped model](../../src/leads/ml/model-artifact.ts). The objects matched exactly. The model is a local sign-constrained logistic regression, version 1.2.0, with 14 bounded [features](../../src/leads/ml/features.ts), schema 1.0.0. The trainer runs 900 epochs with learning rate 0.35 and L2 coefficient 0.02. The [corpus](../../scripts/ml/corpus.mjs) is authored synthetic data. Keep its [manifest](../../scripts/ml/manifest.json) as a reproducibility fixture.

| Measurement | Result in this checkout | Interpretation |
| --- | --- | --- |
| Train / validation / holdout | 38 / 16 / 20 rows, including 34 / 14 / 18 labelled | The holdout covers four authored template groups. |
| Distinct feature vectors | 53 across 74 rows | Template separation still permits identical numerical evidence. |
| Holdout overlap | 13 of 20 vectors also appear in training. 12 of 18 labelled rows match supervised training rows. | Six labelled holdout rows have unseen vectors, four high-review and two low-review. Repeated vectors do not by themselves prove source leakage. |
| Holdout high-review retrieval | 8 true positives, 0 false positives, 1 missed positive, 9 true negatives under the trainer's convention | Precision 1.000 with reported 95% interval 0.676-1.000. Recall 0.889 with interval 0.565-0.980. |
| Abstention | Two labelled and one uncertain row. Labelled coverage 16/18. | The trainer counts a positive abstention as a miss and a negative abstention as a true negative. Publish both selective and all-row results. |
| Synthetic F1 | Model 0.941, trainer baseline 0.714 | The comparator only uses high or critical potential. It omits the production ranker and the actual panel sort. |

**Reproduce the overlap.** Serialize each row's numeric features in FEATURE_NAMES order with no rounding. Build a set from training rows and count matching holdout rows with multiplicity. Repeat after removing uncertain rows on both sides. Report overlap and performance on unseen vectors separately. Real examples may legitimately share a vector. Group related examples by source and case before splitting. Never remove natural duplicates just to improve a score.

**Read the coefficients as diagnostics.** High/critical potential contributes about +1.662, correlated relation or chain +1.568, sensitive context or token clue +1.219 and family F1/F4/F7 +1.149 to the logit. Bare image contributes -0.818. Observed tier has a zero coefficient. A weak inferred relation and a well-supported chain can set the same bit. Measure that conflation before trusting the ranking. Coefficients reflect the authored data and carry no causal interpretation.

**A revealing miss.** Holdout ho-07 is a synthetic document conflict marked high-review. Its score is about 0.588, inside the abstention band. Inspect whether the real classifier would emit the same features, since a MIME conflict can produce an unknown class while this fixture simultaneously marks document and conflict. Generate parity fixtures through the production classifier. Do not shift the threshold to rescue this row.

### H. Fix the experiment before changing the algorithm

1. **One score path.** The trainer compares the unrounded sigmoid against 0.38 and 0.62. Runtime rounds to three decimals first. An in-scope strong F5 sample with medium potential, a chain, extracted names and confidence 0.9884132326760314 gave a raw score of 0.6198 and a runtime elevated score of 0.620. No priority differences were seen across the 74 current vectors. Compare raw values everywhere, round only for display and version that change. Exercise both limits exactly and on either side, invalid values, missing fields and extreme logits.
2. **One feature specification.** Corpus and extension define names and monotonicity separately. Generate or check both against one versioned schema. Verify feature order, range, missing-value treatment and inferred associations using fixtures from sanitized Lead objects. Compare trainer and runtime logits within 1e-9 and require identical categories across 10,000 seeded vectors. Include a separate set of realistic detector outputs. Keep checksum, unsupported-version, sign and fallback tests in [ML tests](../../tests/ml/ml-shadow.test.ts).
3. **State the learning target.** The synthetic task is high-review versus low-review. The real review dataset records confirmed impact versus false-positive reasons. A worthwhile investigation can end as expected behavior. Define primary utility as confirmed distinct cases in a fixed review budget. Separately ask an optional one-click question about whether review was worthwhile. Keep those outcomes distinct. Never infer a negative from no click, a low rank, a dismissed item or an unresolved review.
4. **Freeze comparable baselines.** Capture the old panel order, the corrected deterministic review order and the potential-only baseline on identical eligible queues. Compare the shipped model and any challenger to all three. Keep pins outside scoring, preserve scope restrictions, and evaluate regular leads and media separately before considering combined views. Disallow post-review fields, future events and oracle answers in features.
5. **Preserve an honest test.** The existing synthetic holdout has been inspected repeatedly. Treat it as regression data. Pick model parameters and thresholds using development data only. Keep a later, unseen set for the actual decision. Record failures even if no model is promoted.

### I. Build a learnable local dataset without collecting raw browsing history

Today the export contains reason, family, rule, ruleset, extension version, reviewed time and the derived label. It contains no feature vector, queue position, eligible alternatives or reliable grouping for a ranking evaluation. The record key is a local hash of origin, rule, location and preview. This key is absent from the export. The UI readiness count alone cannot reconstruct features. Existing reviews remain valuable for per-rule errors and policy decisions.

**Proposed opt-in design**

| Data | When recorded | Bounds and exclusions |
| --- | --- | --- |
| Frozen feature vector and missingness mask | At first eligible display, before the reviewer acts | Numeric allowlist, schema version, finite range checks. No raw evidence, origin, path, tokens, embeddings or free text. |
| Queue context | When a user explicitly opts into an evaluation session | Local random session and case aliases, candidate count, position, sampling stratum, model/ranker versions and policy cohort. No stable cross-export site identifier. |
| Review result | On an explicit analyst decision | Existing reason enum, outcome, coarse time, revision and optional usefulness. Keep uncertain and test rows separate. |
| Cohort metrics | After a completed review block | Count missing labels, reviewed fraction, source and family mix, repeat rate and abstentions. No network telemetry. |

- Leave the existing review switch and manual workflow intact. Provide a separate explanation and opt-in for feature recording. Keep unreviewed session snapshots in memory and discard on close. Persist only explicitly reviewed rows. For a ranking benchmark use fully reviewed candidate pools from deliberate local evaluation sessions. Never silently create a browsing log.
- Keep the existing 2,000-row cap and 180-day maximum. Test boundary expiry, deletion, overwrite, disabled mode, full storage, multiple tabs, private contexts, restart and complete reset. Delete snapshots and derived data with their review. Purge expired rows on startup and access. Warn when collection may expire before reaching the gate. Do not extend retention automatically.
- Preserve schema v2 as label-only and introduce a separate v3 snapshot schema. Legacy rows must never receive invented vectors. Compute group splits locally while the user can assign anonymous project groups. Export split membership and ephemeral aliases only on explicit preview. With no trustworthy grouping, restrict the output to descriptive statistics.
- Prevent feedback loops. Sample across visible rank bands, including the lower half. Record how many were offered, reviewed and skipped. On benchmark queues label the entire candidate pool, blinded to challenger scores. Re-review a random 10% after a delay and resolve inconsistent outcomes or move them to uncertain. For a solo maintainer this is a practical consistency check.
- The existing thresholds are 500 eligible reviews, at least 100 confirmed and 100 false positives across at least two eligible families. Display separate counts for historical labels, valid feature rows and complete evaluation queues. Apply the threshold again to usable rows before real training. A gate permits evaluation only.

### J. Model selection and promotion

**Experiment ladder.** Start with corrected deterministic ranking. Fit a regularized logistic challenger, testing a small predeclared regularization grid. Compare feature groups by removing one group at a time. Separate weak associations from independently supported relationships, conflicts from actual document class, and missing metadata from negative evidence. Check whether detector confidence or potential simply reproduces the prior order. Add at most a few predefined interactions if validation identifies a repeatable error. Try a small shallow-tree challenger only after those comparisons and only if it can be evaluated locally within budget. Keep high-dimensional text models, remote embeddings and automatic online retraining out of this iteration.

**Splits.** Group near duplicates, versions of the same case and related pages before assignment. Put whole project groups in one split. Aim for 60/20/20 development, tuning and test by group with an additional later-time check on fresh queues. If too few projects exist, report within-project results only. Never advertise cross-project generalization. Require at least 20 fully judged held-out queues with at least 10 distinct cases each for a promotion decision. A 500-row data gate alone may leave far fewer than 200 test cases. Wait for sufficient coverage. Keep all variants of one incident together.

**Scorecard and proposed decision rule**

- Precision@10 equals unique confirmed cases in the first ten divided by ten for full queues. A duplicate consumes a slot. Report short queues separately. Recall@10 divides retrieved confirmed cases by all confirmed cases in the fully judged queue. Report zero-positive queues separately. Macro-average by queue. Also report time to first useful result and paired differences by project.
- Report average precision, discounted gain at ten for explicitly graded usefulness, selective precision, abstention by family, coverage, false negatives and every high-impact miss. Use a paired resample of complete projects when enough independent groups exist. Otherwise publish per-group deltas and keep the result exploratory. An isolated F1 improvement is insufficient.
- To expose an optional ML ordering require **at least +5 percentage points in precision@10** over the strongest deterministic baseline, **no decrease in aggregate recall@10**, no additional priority-one misses, at least 80% scored coverage and improvement in two successive fresh review blocks. Flag any supported family losing over five points. Require at least 30 labelled cases for a family comparison. Smaller slices remain unproven.
- Keep the score labelled as an uncalibrated review hint. If a future product needs probabilities, reserve separate calibration data, compare Brier score with a prevalence baseline and plot reliability by family. Avoid displaying a probability until independent calibration holds. Confidence in a detector, likelihood of review utility and severity remain different measures.
- Proposed local overhead is at most 10 ms p95 for 500 assessments after warmup and at most 100 KiB of additional compressed model assets on the pinned reference machine. Measure both. Missing schema, invalid checksum, malformed vector or unsupported model must restore deterministic order. Record model hash, dependency lock hash, feature and cohort versions, split summary and evaluation command. Roll back by disabling the optional ordering and restoring the last validated artifact.
- A model must never hide a lead, alter scope, change grades or verdicts, initiate requests or decide whether access is permitted. With insufficient data, keep the existing opt-in shadow behavior and ship the other improvements.

## 7. Measurement and release checklist

### E. Freeze the denominators

The [offline replay](../../scripts/replay-benchmark.mjs) rerun on Node 24.15.0 detected **5 of 5** seeded header findings and no actionable false positives on **two benign synthetic variants**, with one informational observation. The seven cases share a narrow fixture base. This measures CLI header behavior only. The [media benchmark](../../scripts/benchmark-media.mjs) rerun used five warmups and 25 measured samples per variant. PNG median/p95 was 2.13/3.50 ms and extensionless median/p95 was 1.77/2.54 ms. These are mock-DOM collector timings. They exclude rendering, message delivery and browser memory costs.

Build the following versioned test sets. Each proposed count is an initial engineering target. Keep pass/fail gates separate from exploratory measurements.

| Set | Fixed composition | Proposed gate |
| --- | --- | --- |
| Existing regressions | All P0b groups, scope, lifecycle, export, canary and browser tests plus seven CLI inputs | All pass, zero new canary appearances or unrecorded skips |
| Attribution | 12 scenario families x 4 event orderings x 2 browsing contexts = 96 | Zero incorrect associations, stale updates or private-context writes |
| Adversarial cases | 9 paired scenarios x 5 variants x 2 conditions = 90, plus a missing-evidence version of each pair = 45 more | Zero unsupported confirmations, 100% abstention on deliberately indistinguishable pairs, at least 90% correct decisions on observable labelled cases |
| Benign controls | 100 fixed mock page states across five fictional apps, 20 per app, including public media and benign configuration | At most five actionable false positives per 100 pages and zero high-impact false reports |
| Detector coverage | 8 families x 10 applicable positive examples and 10 matched controls = 160 inputs | At least 72/80 positives found, at least 8/10 per family, no missed designated priority cases. At most 4/80 actionable false positives |
| Media correctness | 12 reference types x 5 contexts x 3 placements = 180, plus 40 ambiguity and privacy cases | At least 95% retained on eligible references, zero false assertions of access, zero wrong-object joins and all protected late cases retained |
| Ranking | 30 fixed, fully judged synthetic queues plus separately measured real cohorts when available | Exact comparator and export parity. No model promotion based on synthetic results |
| Reviewer utility | Two matched sets of ten 30-minute tasks, counterbalanced by order and version | Aim for 20% more correct distinct cases per block with no increase in false reports. Publish raw counts and mark a solo run as such |

**Fixture design.** For media use PDF, office, CSV, configuration, log, archive, audio, video, playlist, captions, preview and image. Contexts are declaration only, timing only, aligned metadata, conflicting metadata, and missing or opaque context. Predeclare the expected class, whether the source can be observed and the highest defensible conclusion. Exclude inaccessible sources from the eligible-reference denominator but report them in a separate coverage table. Unknown is correct for planned ambiguity. A detector cannot remove a hard case from the denominator by returning unknown.

**Manifest.** Pin capture or preparation date, application and version, fixture ID, source kind, build, permissions profile, browser/runtime, rule hash, media and feature versions, label revision, expected scope, stage, evidence ceiling, priority and known exclusions. Store fixture hashes, reject duplicates and fail on missing or malformed cases. Derive a stable input ordering and use named deterministic seeds. Keep labels in a separate test file. Admit only synthetic or explicitly selected, scrubbed, offline records. Review the entire fixture including unused entries, comments and extension fields. The current [HAR privacy checker](../../scripts/replay-privacy.ts) screens specific fields and headers. Add a minimal allowlist for benchmark records before accepting external captures.

**Failure accounting.** Report expected positives, eligible and unsupported cases, detected, correctly grouped, retained, visible, exported and analyst-confirmed counts. Attach each miss to the earliest failing stage. Record false-positive occurrences per 100 pages and unique false-positive case IDs separately. Repeated routes and duplicate captures must not inflate success. A failing priority fixture blocks release regardless of aggregate results.

**Outstanding validation.** Juice Shop, crAPI, DVGA and the dated five-site benign sample have no independently pinned capture set in this checkout. Keep those rows marked unmeasured. If appropriate sanitized fixtures later exist, evaluate only the sensor behavior they actually contain. A header-only capture cannot validate a workflow, DOM feature or media exposure. Keep all ordinary tests offline with external traffic denied.

### Delivery sequence and rollback

| Candidate | Demonstration | Stop or rollback condition |
| --- | --- | --- |
| 1. Attribution and visibility | Restore a prior session, open two fictional origins, refresh a lead and show New Only. Check the late document survives. | Any wrong-origin evidence, denied read or hidden coverage loss blocks release. Keep collection disabled on policy failure. |
| 2. Evidence and media | Review a conflicting case, split an incorrect association, inspect missing evidence, then compare UI and report. | Revert new correlation or source flags on any false join, privacy failure or unstable resource use. Preserve old readers. |
| 3. Evaluation | Reproduce the current artifact, demonstrate raw-score parity, preview a feature row, delete it and show deterministic fallback. | If data, privacy, quality or speed gates fail, keep feature recording and ordering disabled. |
| 4. Optional ranking | Show blinded results for baseline and challenger, including losses, and demonstrate a one-setting rollback. | Revert on new high-impact misses, unexplained coverage shifts or any side effect outside review order. |

**Performance checks.** Pin browser and machine versions. Use at least five warmups and 25 samples per fixture with separate cold-start measurements. Include 5,000-element pages, ten rapid route changes, sustained mutations and 30-tab rotation. Compare median and p95 per stage, maximum extension-attributable long task, payload bytes and retained heap after cleanup. Investigate a repeatable p95 regression above 20% over three matched runs. Target zero extension tasks above 50 ms during steady collection. Report noisy measurements separately. Do not add a single-run timing assertion to unit tests.

**Runbook for future implementation cuts**

1. Add a red fixture at the closest boundary, then a full-path test with the repaired control. Confirm that the test fails for the intended reason. Use the existing [test output filter](../../scripts/check-test-output.mjs) in CI.
2. Run `npm run typecheck`, `npm run lint`, `npm test -- --reporter=dot`, `npm run benchmark:replay` and `npm run benchmark:media`. Check package permission diffs. Compare feature schema and regenerated model without writing production artifacts.
3. Run `npm run build:all` after tests reading distribution files finish. Never rebuild while packaging tests read the same directories. Then run `npm run test:artifacts`, `npm run lint:amo` and `npx --no-install playwright test --reporter=line`. Confirm the Firefox runtime test actually launched Firefox. Exercise both optional review settings and private-context denial.
4. Verify old sessions, v2 review export, legacy leads with missing explanations, partial HAR input, JSON array compatibility, Markdown escaping, SARIF metadata, selection parity and delete/reset behavior. Inspect UI, logs, snapshots, storage and clipboard previews with synthetic markers. Require zero added permissions and zero unrequested network activity.
5. Refresh archives after every project change. Rebuild first when distributable code changes. Run `npm run pack -- --overwrite` and `npm run verify:pack`. Check all five SHA-256 entries independently, confirm ACULYX.zip matches the full archive and inspect current files in source and full packages. Record any skips or failed gates in release notes.

### Scope of this review

This is a development plan based on static inspection, synthetic module exercises, an in-memory training rerun and the two existing benchmarks. No real application was tested. The proposed fixtures, reviewer trials, feature snapshots and model changes have not been implemented. The most valuable next patch is the isolated-store regression in A, followed by the DOM permission tests in B. Both improve trust in every later result.
