"""Offline Node-to-Python contract checks. Temporary fixtures only."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
ML = ROOT / "scripts" / "ml"


class ReviewContract(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.inbox = self.root / "inbox"
        features = json.loads((ML / "schema.json").read_text())["featureNames"]
        for index, group in enumerate([0, 1, 19]):
            directory = self.inbox / f"group-{group:016d}"
            directory.mkdir(parents=True)
            rows = []
            for n, (reason, label) in enumerate([
                ("expected-behavior", "false_positive"), ("reviewed-impact", "confirmed")
            ]):
                values = dict.fromkeys(features, 0)
                values["confidenceScore"] = (index * 2 + n) / 10
                rows.append({
                    "reason": reason, "label": label, "family": "F2",
                    "projectGroupAlias": "proj-000000000001",
                    "featureSnapshot": {
                        "schemaVersion": 3, "featureSchemaVersion": "1.0.0",
                        "missingFeatures": [], "features": values,
                    },
                    "snapshotContext": {
                        "projectGroupAlias": "proj-000000000001",
                        "ephemeralSessionAlias": "sess-000000000001",
                        "ephemeralCaseAlias": f"case-{n:012d}", "coarseDayBucket": "2026-12-22",
                    },
                })
            (directory / "sample.json").write_text(json.dumps({"schemaVersion": 3, "rows": rows}))

    def prepare(self):
        return subprocess.run(
            ["node", "--import", "tsx", "scripts/ml/prepare-reviews.ts", str(self.inbox)],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )

    def validate(self, path):
        return subprocess.run(
            [sys.executable, str(ML / "validate-review-dataset.py"), str(path), "--for-training"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )

    def test_disposable_cli_pilot_cannot_be_approved(self):
        # Exercise separate processes with a simulated operator in the temp directory.
        def invoke(action, *arguments, success=True):
            result = subprocess.run(
                ["node", "--import", "tsx", "scripts/ml/review-workflow.ts",
                 action, str(self.inbox), *arguments],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0 if success else 1, result.stderr)
            self.assertNotIn(str(self.inbox), result.stdout + result.stderr)
            self.assertNotIn("case-000000000000", result.stdout + result.stderr)
            return json.loads(result.stdout) if success else result.stderr

        invoke("train", success=False)
        candidate = invoke("train", "--attest-human")
        self.assertNotIn("holdout", candidate)
        report = invoke("evaluate", candidate["candidateId"], "--confirm")
        self.assertEqual(report["report"]["holdout"]["sample"]["rows"], 2)
        self.assertFalse(report["report"]["eligibleForOfflineApproval"])
        self.assertIn("blocked", invoke("approve", report["reportId"], "--confirm", success=False))
        self.assertFalse(invoke("status")["canRollback"])
        replay = invoke("evaluate", candidate["candidateId"], "--confirm")
        self.assertTrue(replay["replay"])
        self.assertEqual(replay["reportId"], report["reportId"])

    def test_round_trip_and_tampering(self):
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        path = self.root / json.loads(result.stdout)["output"]
        check = self.validate(path)
        self.assertEqual(check.returncode, 0, check.stdout)
        with path.open(newline="") as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(len(rows), 6)
        repeat = dict(rows[0], caseKey="case-aaaaaaaaaaaa",
                      confidenceScore=f"{float(rows[0]['confidenceScore']):.4f}")
        modified = self.root / "modified.csv"
        for change, expected in [
            ([*rows, repeat], "Repeated feature vectors"),
            ([dict(rows[0], split="val" if rows[0]["split"] == "train" else "train"), *rows[1:]],
             "deterministic group assignment"),
            ([dict(rows[0], humanReviewed="false"), *rows[1:]], "lack human review"),
            (rows[:-1], "both review classes"),
            ([], "no examples"),
        ]:
            with modified.open("w", newline="") as target:
                writer = csv.DictWriter(target, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(change)
            check = self.validate(modified)
            self.assertEqual(check.returncode, 1)
            self.assertIn(expected, check.stdout)

    def test_invalid_json_stops_without_disclosing_values_or_partial_output(self):
        marker = "private-test-marker"
        (self.inbox / "group-0000000000000019" / "second.json").write_text(marker)
        result = self.prepare()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(marker, result.stdout + result.stderr)
        self.assertEqual(list(self.root.glob("*.csv")), [])

    def test_authored_examples_cannot_pass_training_checks(self):
        check = self.validate(ML / "aculyx-ml-dataset.csv")
        self.assertEqual(check.returncode, 1)
        self.assertIn("synthetic", check.stdout)
        self.assertIn("Repeated feature vectors", check.stdout)


if __name__ == "__main__":
    unittest.main()
