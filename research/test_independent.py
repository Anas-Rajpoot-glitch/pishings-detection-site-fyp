import unittest
from research.independent import binary_metrics, paired_delta, wilson


class IndependentMetricsTests(unittest.TestCase):
    def test_confusion_orientation_and_wilson_bounds(self):
        rows=[dict(archive_id=str(i),label=y,predicted=p,risk_score=s) for i,(y,p,s) in
              enumerate([(0,0,.11),(0,1,.68),(1,0,.32),(1,1,.83),(1,1,.74)])]
        m=binary_metrics(rows)
        self.assertEqual(m["confusion"],{"tn":1,"fp":1,"fn":1,"tp":2})
        self.assertEqual(m["accuracy"]["estimate"],.6)
        self.assertEqual(m["recall"]["estimate"],2/3)
        self.assertIsNone(wilson(0,0))
        self.assertGreater(wilson(0,20)[1],0)
        same=paired_delta(rows,rows)
        self.assertEqual(same["accuracy_delta"],0)
        self.assertEqual(same["paired_stratified_bootstrap_ci95"],[0.0,0.0])
        correct=[{**r,"predicted":r["label"]} for r in rows]
        improved=paired_delta(rows,correct)
        self.assertEqual(improved["corrections"],2)
        self.assertEqual(improved["regressions"],0)
        self.assertEqual(improved["accuracy_delta"],.4)
