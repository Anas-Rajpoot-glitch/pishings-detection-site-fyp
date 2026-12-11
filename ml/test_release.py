"""Regression checks for grouping, release integrity and runtime model explanations."""
import csv
from hashlib import sha256
import json
from pathlib import Path
import shutil
import tempfile
import unittest

import numpy as np

from ml.data import DEFAULT_DATA, add_reviews, digest
from ml.engine import ARMS, lexical, load_release, predict, registered_domain, vector


HERE = Path(__file__).resolve().parents[1]
RELEASE = HERE / "models" / "initial"


class ReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = load_release(RELEASE)
        cls.example = dict(lexical("https://example.org/library"), empty_title=0, external_favicon=0,
                           nb_extCSS=1, login_form=0, domain_age=11000, submit_email=0)

    def test_same_domain_is_grouped(self):
        self.assertEqual(registered_domain("www.a.example.co.uk"), "example.co.uk")
        self.assertEqual(registered_domain("192.0.2.10"), "192.0.2.10")
        original = lexical("https://example.org/library")
        self.assertEqual(original, lexical("https://example.org/library#fragment"))

    def test_explanations_match_direction_and_preserve_score(self):
        plain = predict(self.bundle, self.example)
        result = predict(self.bundle, self.example, explain=True)
        self.assertEqual(plain, {k: v for k, v in result.items() if k != "model_reasons"})
        self.assertGreater(len(result["model_reasons"]), 0)
        expected = "raised" if result["verdict"] == "Phishing" else "lowered"
        self.assertTrue(all(expected in sentence for sentence in result["model_reasons"]))
        self.assertLessEqual(len(result["model_reasons"]), 2)
        self.assertTrue(0 <= result["confidence"] <= 1)

    def test_partial_observations(self):
        fields = lexical("https://example.org/")
        self.assertIsNotNone(predict(self.bundle, fields, arm="url_only")["risk_score"])
        with self.assertRaisesRegex(ValueError, "Page evidence"):
            predict(self.bundle, fields)
        with self.assertRaisesRegex(ValueError, "Page evidence"):
            predict(self.bundle, {**fields, "empty_title": float("nan")})
        self.assertIsNotNone(predict(self.bundle, {**fields, "empty_title": 0})["risk_score"])

    def test_integrity_and_schema(self):
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d)
            shutil.copy(RELEASE / "manifest.json", dest)
            (dest / "model.joblib").write_bytes(b"stale artifact")
            with self.assertRaisesRegex(ValueError, "integrity"):
                load_release(dest)
            m = json.loads((dest / "manifest.json").read_text())
            m["schema_version"] = "incompatible"
            (dest / "manifest.json").write_text(json.dumps(m))
            with self.assertRaisesRegex(ValueError, "schema"):
                load_release(dest)

    def test_reserved_domain_and_current_reviews(self):
        fields = self.example
        original = {"values": vector(fields), "group": digest("example.org"), "record_id": digest("older"),
                    "source": "fixture", "label": 0}
        records = [original]
        splits = {"train": [], "validation": [0], "test": []}
        new_fields = dict(fields, url_length=365)
        new = {"url_features": new_fields, "group_id": digest("other.test"),
               "label": 1, "observed_at": "2026-01-12T00:00:00+00:00"}
        blocked = dict(new, group="sub.example.org")
        del blocked["group_id"]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "reviewed.json"
            p.write_text(json.dumps([new, new, blocked]), encoding="utf-8")
            counts = add_reviews(p, records, splits)
        self.assertEqual(counts["reserved_domain"], 1)
        self.assertEqual(counts["added_to_training"], 1)
        self.assertEqual(records[splits["train"][0]]["group"], new["group_id"])

    def test_independent_holdout_and_metrics(self):
        domain_sets = {name: set() for name in ("train", "validation", "test")}
        with (RELEASE / "split_manifest.csv").open(encoding="utf-8") as f:
            for row in csv.DictReader(f):
                domain_sets[row["split"]].add(row["group_id"])
        a, b, c = domain_sets.values()
        self.assertFalse((a & b) | (a & c) | (b & c))
        metrics = json.loads((RELEASE / "metrics.json").read_text())
        self.assertEqual(len(metrics["validation_candidates"]), 10)
        self.assertEqual(metrics["dataset_sha256"], sha256(DEFAULT_DATA.read_bytes()).hexdigest())
        with (RELEASE / "heldout_predictions.csv").open(encoding="utf-8") as f:
            samples = list(csv.DictReader(f))
        for arm in ARMS:
            scores = np.array([float(row[arm]) for row in samples])
            labels = np.array([int(row["label"]) for row in samples])
            predicted = scores >= metrics["selected"][arm]["threshold"]
            self.assertAlmostEqual((predicted == labels).mean(), metrics["test"][arm]["accuracy"])


if __name__ == "__main__":
    unittest.main()
