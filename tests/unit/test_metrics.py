import unittest
from evaluation.metrics import citation_metrics, latency_summary, retrieval_metrics


class MetricsTests(unittest.TestCase):
    def test_retrieval_metrics(self):
        result = retrieval_metrics(["a", "b", "b"], ["a", "c"])
        self.assertEqual(result["hit_count"], 1)
        self.assertEqual(result["precision"], 0.5)
        self.assertEqual(result["recall"], 0.5)
        self.assertEqual(result["f1"], 0.5)

    def test_missing_citations_have_invalid_rate_one(self):
        result = citation_metrics([], ["a"])
        self.assertFalse(result["all_citations_valid"])
        self.assertEqual(result["invalid_citation_rate"], 1.0)

    def test_latency_summary(self):
        result = latency_summary([1, 2, 3, 4, 5])
        self.assertEqual(result["count"], 5)
        self.assertEqual(result["median_seconds"], 3.0)


if __name__ == "__main__":
    unittest.main()
