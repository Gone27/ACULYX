# ACULYX defensive accuracy plan

## Scope and decisions

This pass covers protection for the person browsing, evidence quality, and the reliability of the existing local review model. It uses offline inputs and disposable browser profiles. No new host grants, remote queries, active checks, automatic actions or model promotion are needed.

| Priority | Defect or uncertainty | Implementation and acceptance test |
|---|---|---|
| P0 | The notice observer counts sibling hosts against the 32-origin limit before the worker removes them. An ordinary page can show a warning for overflow and lose a later external request. | Filter ordinary same-site hosts before the cap. Exercise more than 32 sibling hosts followed by an external request and verify the remaining notice and badge in Chromium. |
| P0 | The short suffix list can merge unrelated tenants. A final DNS dot can instead split the same site. | Use a packaged public suffix list with private suffixes for privacy notices only. Test ordinary domains, shared hosting, multi-label suffixes, trailing dots, IP addresses and lookalike names. Keep approval keys specific to the full origin. |
| P0 | Incomplete coverage is presented with the same badge as a policy block or unapproved request. | Keep coverage information in the panel. Reserve the attention badge for a reported block or an observed unapproved resource. Regression tests must distinguish all three. |
| P1 | The bundled model uses a threshold-based metric that counts abstentions as negatives. Its split groups are separate, but many identical vectors reappear in the holdout. | Recompute predictions from the shipped parameters. Report answered cases, abstentions, uncertainty, duplicate vectors, overlap and the legacy elevated-versus-rest figures separately. Fail on artifact or schema mismatch. |
| P1 | Malformed parameters can yield a neutral-looking score. The interface promises fallback for uncertain results even though their numeric scores can participate in advisory ordering. | Reject invalid vectors and parameters. Exclude uncertain and malformed scores from advisory comparisons. Test thresholds, bounds, fallback and unchanged default order. |
| P2 | Small, authored examples cannot support a deployment accuracy claim. | Keep the fitted fixture model experimental and off by default. Require independent human-reviewed outcomes, group and time separation, comparison with a fixed baseline and uncertainty intervals before any promotion. |

## Validation and stop conditions

Run the labeled regression controls, the offline model audit, the general unit and browser suites, type checking, lint, package tests and ZIP verification. Require zero regressions on the fixed privacy controls. Distinguish unsupported signals and unknown outcomes from negatives. Browser policy reports only establish what the browser reported. A resource observation does not prove disclosure of personal data.

Keep the release hold if the reported Brave incident, human accessibility checks or broader real-world validation remain open. Roll back the notice changes independently of the experimental model. A model audit failure must not change browser access, change a grade or trigger a request.

## Implemented results · 22 December 2026

### False positives and omissions

The [precision corpus](../tests/rules/precision-corpus.test.ts) previously returned 1 for a zero denominator and lacked a negative control for one of its 12 checks. Undefined precision or recall now returns null. Each check requires at least one positive and one negative case. The assertions measure the named rule on that case. They cannot detect every unrelated warning emitted for the same input.

| Fixed synthetic checks | Expected alerts | Expected non-alerts | False alerts | Missed alerts |
|---|---:|---:|---:|---:|
| Exact configuration | 9 | 9 | 0 | 0 |
| Heuristic controls | 3 | 3 | 0 | 0 |

The [privacy notice tests](../tests/background/privacy-notices.test.ts) cover same-site siblings, private hosting tenants, multi-label domains, lookalike domains, trailing dots, local hosts and IP addresses. [Observer tests](../tests/background/privacy-observer.test.ts) cover report-only policies, duplicate events, unsupported features and pending notifications at shutdown. [Chromium](../tests/e2e/privacy-notices.spec.ts) uses local fixtures to check these sequences.

- A page loads styles from 36 sibling hosts and twice from one external origin. The external origin appears once and siblings consume no slots.
- An approved external origin stops triggering its own warning. A browser-enforced location block remains visible. Approval on one site does not silence the same origin on another site.
- A burst of external requests fills the 32-origin list. After approval of the displayed origins, partial coverage remains visible without a false alarm badge. Monitoring off clears the notice.

The bundled tldts 7.6.10 dependency adds approximately 354 kB uncompressed to the worker chunk. It avoids runtime network lookups. Recheck the suffix fixtures on dependency updates. These are domain-based judgments, so a private tenant under an unlisted suffix or a delegated subdomain can still be grouped with its parent. An external request is not evidence of a data transfer or wrongdoing. Block reporting depends on the browser.

### Model parameters and evidence

The [artifact](../src/leads/ml/model-artifact.ts) is logistic regression version 1.2.0, feature schema 1.0.0. The [trainer](../scripts/ml/train-review-priority.mjs) fits on the 34 high/low review labels in 38 synthetic training rows. The validation split has 16 rows and the holdout has 20. The score describes review priority. No accuracy for confirmed website defects can be derived from these labels.

| Parameter | Shipped value |
|---|---|
| Inputs | 14 bounded values in [0, 1] |
| Coefficients | 14 weights plus intercept −1.86629. One weight is zero. |
| Training configuration | 900 epochs, learning rate 0.35, L2 coefficient 0.02, constrained signs |
| Decision rule | Standard at or below 0.38, elevated at or above 0.62, abstain in between |
| Calibration | Uncalibrated. Display rounding occurs after the decision. |
| Production validation | None. Experimental setting defaults to off. |

[The audit](../scripts/ml/audit-review-model.ts) uses the installed coefficients and verifies the checksum, schema, group separation and published holdout counts. It never refits the model. Run `npm run audit:model` for the aggregate output and compare with [the checked-in results](review-model-audit.json).

| Measure | Synthetic result | Nominal 95% Wilson interval |
|---|---:|---:|
| Labeled cases receiving a decision | 16/18 (88.9%) | 67.2–96.9% |
| Accuracy among decisions | 16/16 (100%) | 80.6–100% |
| False positive rate among decided low-review rows | 0/8 (0%) | 0–32.4% |
| Precision for elevated review | 8/8 (100%) | 67.6–100% |
| Recall across all high-review rows | 8/9 (88.9%) | 56.5–98.0% |

Eight high and eight low labels received correct decisions. One high and one low label received no decision. Two further rows have uncertain reference labels and are excluded from accuracy. The legacy elevated-versus-rest convention counts the abstained low label as a true negative and the abstained high label as a false negative. The new audit shows both conventions separately.

**Overlap limits the result.** Thirteen holdout rows match training vectors, including twelve matches to supervised training rows. A matching vector does not prove a duplicate case. The 14 features can map different cases to identical values. Of seven rows without a training match, six were labeled. All six were correct, with only two low-review examples. The intervals above describe row counts and assume independence that repeated fixtures may violate. Real-world accuracy and false-positive rates remain unknown.

### Operating safeguards and next decision

Invalid numeric parameters, missing weight entries and malformed lead metadata now fall back or return an invalid score. In the optional experimental order, scored abstentions and invalid scores use the standard order within the unscored group. Pins still take precedence. The default order, model file, weights, thresholds and permission defaults were left unchanged.

For future validation, keep reviewer uncertainty separate from negative outcomes, group by project and time before evaluation, report duplicate-vector overlap separately and reserve a fresh group for any promotion decision. Predefine the acceptable false-alert rate and minimum coverage with the release owner. Require a reliable interval at those limits, including by group, before making a production claim. Do not tune against these 20 examples.

## Verification

On 22 December 2026, 1,448 unit tests in 100 files, 40 browser tests and 26 package checks passed. Type checking, lint and Firefox package validation passed. Private-window deletion, repeated failures, eventual recovery and worker restart passed in disposable Brave and Chromium profiles. Synthetic Brave refresh recovery passed. The original reported incident was not reproduced on the affected profile. The release hold and deferred usability checks remain in effect.

The [launch evidence](launch-evidence.json) records this pass separately under `defensiveAccuracy`. The [release review](LAUNCH_REVIEW.md) retains the earlier results and open decisions.
