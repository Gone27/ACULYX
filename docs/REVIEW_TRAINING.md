# Training and evaluating an offline review model

This workflow measures agreement with explicit human decisions on the surviving ACULYX feature vectors. The active model here is a **local comparison reference**. The browser keeps its packaged model and settings. No command publishes models, changes extension permissions, updates a browser queue or sends data over the network.

## Before the first run

Follow the [collection guide](REVIEW_DATASET.md). Keep related exports in the same randomly named group. Use an inbox whose parent is outside this checkout. Keep the same private parent for future inboxes. Preparation, training and evaluation use the original grouped JSON files, so there is no manual CSV editing step. The CSV validator remains a separate preflight.

Use only decisions actually recorded by people. A program cannot identify the reviewer from anonymized data. The training flag records your assertion that the inbox consists of genuine reviews. Unit tests simulate reviews only in disposable directories. Do not import agent judgments, mock exports, benchmark fixtures or generated labels as real reviews.

In PowerShell at the repository root, inspect the collection first.

```powershell
$inbox = Join-Path $HOME 'ACULYX-review-inbox'
npm run dataset:prepare -- $inbox
```

Check the exclusion counts and class totals for each split. Preparation can remove many reviews when the same feature vector occurs repeatedly. Only the two decisive review labels enter the fit. Uncertain, missing, conflicted and test-fixture rows cannot be used as negatives.

## Freeze a candidate

After verifying the human source of the data, run the following command.

```powershell
npm run model:review -- train $inbox --attest-human
```

Save the full `candidateId` from the result. The command requires both labels in each split. It fits the existing constrained logistic regression on the training rows only. It uses the 14 features in schema order, fixed training settings and the bundled thresholds. It leaves reviewer metadata out of the feature vector. Validation results compare the candidate with the current reference on identical examples.

No holdout scores are returned during training. The pipeline uses split membership, duplicate checks and label availability during preparation. The candidate binds the prepared CSV digest, current reference, schema, validation and parameters. The holdout remains visible to the operator. Freeze the entire inbox and code version between commands.

## Evaluate once

Choose the candidate using development data. **Evaluation consumes these held-out groups**, including on a failed result. Small pilots qualify for a report but cannot be approved. For a serious run, wait until the approval sample requirements are met.

```powershell
$candidate = 'REPLACE_WITH_FULL_CANDIDATE_ID'
npm run model:review -- evaluate $inbox $candidate --confirm
```

Record the returned `reportId`. The command reproduces the candidate from training data, checks its digest against the stored artifact, then scores the untouched holdout against the same reference. The report contains aggregate results for both models and any reasons approval was blocked.

| Measure | Interpretation |
| --- | --- |
| `correctDecisionsPerLabeledRow` | Correct decisions divided by all labeled rows. Abstentions earn no credit. |
| `coverage` | Fraction of labeled rows receiving a decision |
| `decidedOnly.accuracy` | Agreement on answered rows only. Always read with coverage. |
| `abstainHigh` and `abstainLow` | Deferred decisions by true review class |
| `elevatedVsRest` | Precision, recall and false-positive rate for the elevated class. A deferred positive counts as missed. |
| `wilson95` | Row-level interval for a proportion, assuming independent rows. Undefined ratios appear as null. |

These scores apply to the deduplicated, unambiguous subset. Several reviews may come from the same project. Intervals can understate uncertainty. This dataset cannot establish queue-level ranking quality, independent reviewer agreement or the rate of verified defects in real traffic. The report leaves production accuracy unknown.

## Decide whether to replace the local reference

These project defaults cannot guarantee statistical reliability. The minimum sample sizes are 1,000 train, 200 validation and 400 holdout rows. Each split must have at least three groups and at least 50 examples of each class. Both validation and holdout require defined, non-decreasing coverage, precision, recall and correct decisions per labeled row relative to the current reference. The last measure must strictly improve on the holdout. A small improvement can be sampling noise. Review the counts and intervals before deciding.

If the report is acceptable and the eligibility flag is true, approve that exact report.

```powershell
$report = 'REPLACE_WITH_FULL_REPORT_ID'
npm run model:review -- approve $inbox $report --confirm
npm run model:review -- status $inbox
```

Approval reproduces the candidate and report again, verifies their digests and checks that the reference has not changed. The initial reference is the bundled artifact. A successful approval changes which model future offline evaluations compare against. Browser release remains a separate decision. The old fixture-only trainer still reproduces the bundled model.

To restore the previous offline reference, use the active report ID shown by status.

```powershell
npm run model:review -- rollback $inbox $report --confirm
```

Rollback keeps the evaluation history and does not make an old holdout fresh.

## Privacy and repeat runs

- The private folder `.aculyx-review-registry` sits beside the inbox. It holds immutable candidate and report JSON files named by their SHA-256 digests, plus a checksummed state file and a temporary lock. State contains fingerprints of groups and vectors. Treat these as sensitive. A small feature space can make fingerprints linkable.
- A replay of the identical evaluation returns the same report marked as a replay. Changes to the candidate, inbox or reference can invalidate approval. Reusing prior holdout groups or feature vectors as fresh evidence is blocked within the registry. Future evaluations need a fresh held-out sample. Keep earlier inboxes intact and use another inbox under the same parent for an independent collection.
- A digest detects content changes. It cannot authenticate the operator or guard against deliberate replacement of the entire registry. Keep a private backup. Restoring an old state, changing parents or deleting the registry can lose holdout history. Renaming groups or moving related cases undermines project isolation.
- On a registry or lock error, stop concurrent runs and check the private directory. Restore from a trusted backup if necessary. Keep these files outside source control and release archives.

## Repeatable checks

```powershell
npm test -- --reporter=dot tests/ml tests/security/packaging.test.ts
python tests/ml/test_review_dataset.py -v
npm run audit:model
```

The final command audits the shipped synthetic fixture model. Its numbers are separate from the human-review report.
