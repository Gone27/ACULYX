# Building a local ACULYX review dataset

Start with explicit human decisions and the 14 numbers ACULYX recorded **before** each decision. This workflow prepares an offline CSV. It does not upload anything, change browser settings, fit weights or replace the installed model. The historical training script still uses synthetic fixtures only.

Once you have real human decisions, follow the [offline training and evaluation guide](REVIEW_TRAINING.md) to freeze a candidate, compare it on a separate holdout and decide whether to replace the local reference.

## Collect the first batch

1. In a regular browser window, open ACULYX settings. Enable **Save explicit reviews to a local dataset** and **Save pre-review ML feature snapshots** before viewing new items. Both are optional. Old reviews without snapshots cannot be reconstructed.
2. Review varied items from the top, middle and end of the queue. Include ordinary and ambiguous examples. Record the decision you can support. Mark insufficient evidence when unsure. A usefulness rating is a separate opinion. Leaving an item open gives no label.
3. Select **Preview export**, inspect the contents and select **Save JSON**. Keep each file private. The extension expires reviews after 180 days and holds up to 2,000 at a time. Export periodically if you want to keep a longer history. Files saved outside the extension have their own lifetime. Disabling collection does not erase downloaded files.
4. In PowerShell at the project root with dependencies installed, create a private inbox and its first random group folder. Use a new inbox under an existing private parent outside the repository.

```powershell
$inbox = Join-Path $HOME 'ACULYX-review-inbox'
npm run dataset:init -- $inbox
```

Place the saved JSON in the new `group-…` folder. Give subsequent exports distinct filenames ending in `.json`. Use only ACULYX v3 exports. Each file must be at most 16 MiB and 2,000 rows. Keep unrelated files out of the inbox.

**Keep related exports together.** Reuse the same folder for every export that might contain the same project, even if the browser generated fresh aliases. A cumulative export spanning multiple projects belongs with all overlapping exports. When in doubt, use a single group. Run the initialization command again only for an independent group. Keep the random folder names stable. Moving one related export to a new group can leak project information across splits.

## Prepare and verify

```powershell
npm run dataset:prepare -- $inbox
```

Check the console summary. The CSV named by `output` is written **beside** the inbox in its parent directory. Use the file from the current run. Its name depends on its contents. Identical runs reuse the file, changed rows produce a new file, and an existing file with unexpected contents is never overwritten. No CSV is created if zero rows survive. Keep only the versions you need and remove obsolete copies yourself.

With Python 3 installed, replace the example filename below with the reported one.

```powershell
python scripts/ml/validate-review-dataset.py (Join-Path $HOME 'reviews-REPLACE-ME.csv') --for-training
```

A single group can produce a useful collection file even though the training check will fail. Each group is assigned to one split by a stable hash with approximate probabilities of 60% training, 20% validation and 20% holdout. Small collections can have empty splits. Collect independent groups until both decisions appear in every split. Avoid moving groups or copying rows to reach a target. Passing this minimum check says nothing about statistical reliability. Freeze the evaluation data before comparing models.

## Interpret the counts

| Report field | Meaning |
| --- | --- |
| `totalRows` | Rows read across all files, including repeated exports |
| `fixtures`, `noSnapshot` | Excluded test fixtures and historical rows without a frozen snapshot |
| `inputRows`, `distinctVectors` | Remaining rows and distinct ordered 14-number inputs before exclusions |
| `excluded.conflict` | All rows for an input with differing labels or an explicit review disagreement |
| `excluded.uncertain` | Rows with only insufficient evidence |
| `excluded.crossSplit` | All remaining rows whose input occurs in more than one split |
| `excluded.repeated` | Extra identical inputs in one split after the checks above |
| `kept`, `uniqueGroups`, `splits` | Final distinct inputs, represented groups and decision counts per split |

The exclusion counts refer to rows, applied in table order. Repeating a decision many times never wins a disagreement. Recheck decisions in the original review context. If a corrected export supersedes an older file, move the obsolete copy outside the inbox only after confirming the replacement still covers the reviews you need. Unresolved disagreements stay excluded.

Manual confirmation maps to high review priority. Expected behavior and wrong context map to low priority. These are proxies for review decisions. The pipeline cannot authenticate a reviewer, verify a claim or infer reviewer confidence. It records one reviewer and unknown confidence. A second rating from the same person does not establish independent agreement.

The comparison uses exact numeric values, ignoring row order, filenames, aliases, dates and labels. Different cases can share an input and collapse together. A case with changed features can look new across exports because browser aliases rotate. Stable grouping limits leakage in that situation. The resulting class proportions need not represent real traffic.

## Troubleshooting and reproducibility

If preparation stops, check for a wrong folder, a malformed export, a schema mismatch, an incomplete snapshot, a repeated case alias with changing features, or a conflicting output file. Test a copy of a single export in an isolated inbox with the original group folder name. Keep identifiers and raw rows out of logs. The output contains only allowlisted columns, but even pseudonymous data is private.

Run the audit and the cross-language tests without any private files.

```powershell
npm run dataset:audit
python tests/ml/test_review_dataset.py -v
```

The bundled 74 authored rows contain 53 distinct vectors. The conservative filter retains 37 rows after excluding 8 uncertain rows, 27 rows involved in cross-split overlap and 2 extra repeats. Only 6 retained rows belong to the holdout. These are test fixtures. Their counts do not establish real-world accuracy. The audit leaves the historical fixture files and model intact.
