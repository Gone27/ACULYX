#!/usr/bin/env python3
"""Validate ACULYX review-priority CSVs without printing row values.

Usage: python3 scripts/ml/validate-review-dataset.py <csv> [--for-training]
The validator is a preflight only; it never modifies data or trains a model.
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import re
import sys
from collections import Counter
from pathlib import Path

# Strict input contract. Add columns only after a privacy and feature-schema review.
META_COLUMNS = {
    "caseKey", "programGroupKey", "featureSchemaVersion", "split", "reviewLabel", "vulnerabilityDisposition",
    "dispositionReason", "reviewerConfidence", "reviewerCount", "humanReviewed",
    "corpusOrigin", "family", "coarseDayBucket", "reviewUsefulness",
}
FEATURE_COLUMNS = {
    "isScopeInScope", "isScopeOutOfScope", "isObservedTier",
    "isWhisperOrWeak", "confidenceScore", "isHighOrCriticalPotential",
    "isSecretOrAuthOrBodyFamily", "hasMediaObservation", "mediaIsDocumentOrManifest",
    "mediaIsBareImage", "hasSensitiveContextOrTokenClue",
    "hasClassificationOrDispositionConflict", "hasCorrelatedRelationOrChain",
    "hasRichSanitizedContext",
}
EXPECTED = META_COLUMNS | FEATURE_COLUMNS
SPLITS = {"train", "val", "holdout"}
REVIEW_LABELS = {"high-review", "low-review", "uncertain"}
DISPOSITIONS = {"confirmed", "likely", "informational", "false_positive", "unresolved"}
DISPOSITION_REASONS = {
    "corroborated-exposure", "public-by-design", "placeholder", "authorized-test-fixture",
    "scope-unclear", "insufficient-evidence", "duplicate", "other-adjudicated",
}
FAMILIES = {"F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "unknown"}
REVIEW_USEFULNESS = {"low", "medium", "high", "unrated"}
CORPUS_ORIGINS = {"human-reviewed-aculyx", "authorized-lab", "public-benchmark-mapped", "synthetic-authored-fixture"}
ALLOWED_PAIRS = {
    "high-review": {"confirmed", "likely"},
    "low-review": {"informational", "false_positive"},
    "uncertain": {"unresolved"},
}
BOOL_COLUMNS = {
    "isScopeInScope", "isScopeOutOfScope", "isObservedTier",
    "isWhisperOrWeak", "isHighOrCriticalPotential", "isSecretOrAuthOrBodyFamily",
    "hasMediaObservation", "mediaIsDocumentOrManifest", "mediaIsBareImage",
    "hasSensitiveContextOrTokenClue", "hasClassificationOrDispositionConflict",
    "hasCorrelatedRelationOrChain", "hasRichSanitizedContext",
}
SENSITIVE_PATTERNS = [
    re.compile(r"https?://|www\.", re.I),
    re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I),
    re.compile(r"\bBearer\s+\S+", re.I),
    re.compile(r"\b(?:sk|pk|ghp|github_pat|AKIA)[-_][A-Za-z0-9_-]{8,}\b", re.I),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"),
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", type=Path)
    parser.add_argument("--for-training", action="store_true", help="require unique, reviewed local examples and both classes in every split")
    args = parser.parse_args()
    errors: list[str] = []
    warnings: list[str] = []
    try:
        with args.csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            headers = reader.fieldnames or []
            if len(headers) != len(set(headers)):
                errors.append("Duplicate column names detected.")
            unexpected = set(headers) - EXPECTED
            missing = EXPECTED - set(headers)
            if unexpected:
                errors.append(f"Unapproved columns detected ({len(unexpected)}); possible privacy/schema expansion.")
            if missing:
                errors.append(f"Required columns missing ({len(missing)}).")
            if unexpected or missing or len(headers) != len(EXPECTED):
                print("Schema check failed. No cell contents were printed.")
                for message in errors:
                    print(f"ERROR: {message}")
                return 2
            rows = list(reader)
    except (OSError, UnicodeError, csv.Error):
        print("ERROR: Could not safely read the CSV. No cell contents were printed.")
        return 2

    vectors: dict[tuple[float, ...], set[str]] = {}
    repeated_vectors = 0
    split_labels: set[tuple[str, str]] = set()
    seen_cases: set[str] = set()
    group_splits: dict[str, str] = {}
    split_counts: Counter[str] = Counter()
    duplicate_count = 0
    leakage_count = 0
    sensitive_count = 0
    incomplete_count = 0
    contradiction_count = 0
    unreviewed_count = 0
    synthetic_count = 0

    for row in rows:
        # Never include input values in any diagnostic.
        if None in row or any(value is None for value in row.values()):
            errors.append("CSV row width does not match the header.")
            continue
        if any(pattern.search(value or "") for value in row.values() for pattern in SENSITIVE_PATTERNS):
            sensitive_count += 1
        case_key = (row.get("caseKey") or "").strip()
        group_key = (row.get("programGroupKey") or "").strip()
        if not case_key or not group_key or any(not (row.get(c) or "").strip() for c in EXPECTED):
            incomplete_count += 1
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", case_key) or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", group_key):
            errors.append("Case/group identifiers must be bounded opaque IDs, not free text or URLs.")
        if case_key in seen_cases:
            duplicate_count += 1
        seen_cases.add(case_key)

        split = row.get("split", "")
        if split not in SPLITS:
            errors.append("Invalid split category detected.")
        split_counts[split] += 1
        if group_key:
            old_split = group_splits.setdefault(group_key, split)
            if old_split != split:
                leakage_count += 1

        if row.get("featureSchemaVersion") != "1.0.0":
            errors.append("Feature schema version does not match the checked-in runtime schema.")
        if row.get("dispositionReason") not in DISPOSITION_REASONS:
            errors.append("Disposition reason must use an approved non-free-text category.")
        if row.get("family") not in FAMILIES:
            errors.append("Finding family must use an approved category.")
        if row.get("reviewUsefulness") not in REVIEW_USEFULNESS:
            errors.append("Review usefulness must use an approved category.")
        if row.get("corpusOrigin") not in CORPUS_ORIGINS:
            errors.append("Corpus origin must use an approved category.")
        if not re.fullmatch(r"[0-9]{4}-(?:0[1-9]|1[0-2])", row.get("coarseDayBucket", "")):
            errors.append("Date metadata must use a coarse YYYY-MM bucket.")
        if row.get("reviewLabel") not in REVIEW_LABELS or row.get("vulnerabilityDisposition") not in DISPOSITIONS:
            errors.append("Invalid label category detected.")
        elif row["vulnerabilityDisposition"] not in ALLOWED_PAIRS[row["reviewLabel"]]:
            contradiction_count += 1

        try:
            if row.get("humanReviewed", "").lower() not in {"true", "false"}:
                raise ValueError
            reviewed = row["humanReviewed"].lower() == "true"
            reviewers = int(row.get("reviewerCount", ""))
            confidence = row.get("reviewerConfidence", "")
            if reviewers < 0 or confidence not in {"low", "medium", "high", "unknown"}:
                raise ValueError
            if reviewed and reviewers < 1:
                errors.append("Reviewed rows must have at least one reviewer.")
            if not reviewed:
                unreviewed_count += 1
        except ValueError:
            errors.append("Invalid reviewer metadata type or value detected.")

        origin = (row.get("corpusOrigin") or "").lower()
        if not origin or "synthetic" in origin or not row.get("dispositionReason", "").strip():
            synthetic_count += 1

        if args.for_training:
            if not re.fullmatch(r"case-[0-9a-f]{12}", row["caseKey"]) or not re.fullmatch(r"grp-[0-9a-f]{12}", row["programGroupKey"]):
                errors.append("Training blocked: unexpected local key format.")
            bucket = int(hashlib.sha256(f"split:{group_key}".encode()).hexdigest()[:4], 16) % 10
            expected_split = "train" if bucket < 6 else "val" if bucket < 8 else "holdout"
            if split != expected_split:
                errors.append("Training blocked: split does not match deterministic group assignment.")
            if origin != "human-reviewed-aculyx":
                errors.append("Training blocked: expected local human-reviewed provenance.")
            if row["reviewLabel"] == "uncertain":
                errors.append("Training blocked: unresolved review labels.")
            if (row["reviewLabel"], row["vulnerabilityDisposition"], row["dispositionReason"]) not in {
                ("high-review", "confirmed", "corroborated-exposure"),
                ("low-review", "false_positive", "other-adjudicated"),
            }:
                errors.append("Training blocked: inconsistent local review decision.")
            split_labels.add((split, row["reviewLabel"]))

        features = {}
        scope_values = []
        for column in sorted(FEATURE_COLUMNS):
            value = (row.get(column) or "").strip()
            try:
                number = float(value)
                if not (0.0 <= number <= 1.0):
                    raise ValueError
                if column in BOOL_COLUMNS and number not in (0.0, 1.0):
                    raise ValueError
                if column == "confidenceScore" and not (0.0 <= number <= 1.0):
                    raise ValueError
                features[column] = number
                if column.startswith("isScope"):
                    scope_values.append(number)
            except ValueError:
                errors.append("Invalid, missing, or out-of-range feature value detected.")
                break
        else:
            key = tuple(features.values())
            if key in vectors:
                repeated_vectors += 1
            vectors.setdefault(key, set()).add(split)
            if features["isObservedTier"] + features["isWhisperOrWeak"] > 1:
                errors.append("Observed and weak indicators cannot both be active.")
        if len(scope_values) == 2 and sum(scope_values) > 1.0:
            errors.append("In-scope and out-of-scope indicators cannot both be active.")

    if not rows:
        errors.append("Dataset contains no examples.")
    if repeated_vectors:
        cross_split = sum(len(splits) > 1 for splits in vectors.values())
        target = errors if args.for_training else warnings
        target.append(f"Repeated feature vectors: {repeated_vectors} extra rows, {cross_split} vectors across splits.")
    if args.for_training and any(
        (split, label) not in split_labels
        for split in SPLITS for label in ("high-review", "low-review")
    ):
        errors.append("Training blocked: each split needs both review classes.")
    if duplicate_count:
        errors.append(f"Duplicate case keys detected ({duplicate_count}).")
    if leakage_count:
        errors.append(f"Group split leakage detected ({leakage_count} conflicting row assignments).")
    if sensitive_count:
        errors.append(f"Potential sensitive content found in {sensitive_count} row(s); values suppressed.")
    if incomplete_count:
        errors.append(f"Incomplete rows detected ({incomplete_count}).")
    if contradiction_count:
        errors.append(f"Review/disposition contradictions detected ({contradiction_count}).")
    if args.for_training and unreviewed_count:
        errors.append(f"Training blocked: {unreviewed_count} row(s) lack human review.")
    if args.for_training and synthetic_count:
        errors.append(f"Training blocked: {synthetic_count} row(s) are synthetic or lack required provenance metadata.")

    print(f"Rows checked: {len(rows)}. Unique vectors: {len(vectors)}.")
    print("Split counts: " + ", ".join(f"{name}={split_counts.get(name, 0)}" for name in sorted(SPLITS)))
    print("Input values and identifiers were not printed.")
    if errors:
        for message in dict.fromkeys(errors):
            print(f"ERROR: {message}")
        return 1
    if unreviewed_count or synthetic_count:
        warnings.append("Dataset passes structural checks but is not cleared for training.")
    for message in warnings:
        print(f"WARNING: {message}")
    print("PASS: requested dataset checks completed. These checks do not establish model accuracy.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
