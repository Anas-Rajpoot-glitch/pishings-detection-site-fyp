import tempfile
import unittest
from pathlib import Path
from .intake import import_snapshot, merge_snapshots, write


class IntakeTests(unittest.TestCase):
    def test_verification_review_deduplication_and_conflict(self):
        with tempfile.TemporaryDirectory() as dirname:
            root = Path(dirname)
            clock = "2026-01-01T12:00:00Z"
            (root/"phish.csv").write_text(
                "phish_id,url,verified,verification_time\n"
                "1,https://demo-a.test/x,yes,2026-01-01T08:00:00Z\n"
                "2,https://demo-b.test/x,no,2026-01-01T08:00:00Z\n", encoding="utf-8")
            confirmed = import_snapshot("phishtank", root/"phish.csv", clock)
            self.assertEqual(confirmed["counts"], {"unverified":1, "imported":1})
            (root/"community.txt").write_text("https://demo-a.test/x#fragment\n", encoding="utf-8")
            community = import_snapshot("openphish",root/"community.txt", clock)
            (root/"ranks.csv").write_text("1,demo-c.test\n2,demo-a.test\n", encoding="utf-8")
            (root/"reviews.csv").write_text(
                "url,decision,reviewer,reviewed_at,evidence_ref\n"
                "https://demo-c.test/,legitimate,reviewer,2026-01-01T09:00:00Z,fixture-1\n"
                "https://demo-a.test/x,legitimate,reviewer,2026-01-01T10:00:00Z,fixture-2\n"
                "https://not-ranked.test/,legitimate,reviewer,2026-01-01T10:00:00Z,fixture-3\n", encoding="utf-8")
            legit = import_snapshot("tranco", root/"ranks.csv", clock, root/"reviews.csv")
            self.assertEqual(legit["counts"], {"unranked_or_unreviewed":1, "imported":2})
            inputs = []
            for i, snapshot in enumerate([confirmed,community,legit]):
                path = root/f"snapshot{i}.json"
                write(path, snapshot)
                inputs.append(path)
                self.assertNotIn("https://demo", path.read_text())
            rows, audit = merge_snapshots(inputs[:2])
            self.assertEqual(len(rows), 1)
            self.assertEqual(audit["duplicate_observations"], 1)
            self.assertEqual(len(rows[0]["provenance"]), 2)
            rows, audit = merge_snapshots(inputs)
            self.assertEqual([r["label"] for r in rows], [0])
            self.assertEqual(len(audit["conflicts_quarantined"]), 1)
