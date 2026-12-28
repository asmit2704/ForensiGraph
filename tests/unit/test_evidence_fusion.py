import unittest
from rag.evidence_fusion import fuse_evidence


class EvidenceFusionTests(unittest.TestCase):
    def test_merges_duplicate_ids_and_preserves_sources(self):
        semantic = [{"event": {"event_id": "sysmon-1", "event_type": "PROCESS_CREATE"}, "score": 0.91}]
        graph = [{"event": {"id": "sysmon-1"}, "process": {"id": "{guid}"}, "retrieval_source": "neo4j_seed"}]
        result = fuse_evidence(semantic, graph)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["event"]["event_id"], "sysmon-1")
        self.assertIn("faiss", result[0]["retrieval_sources"])
        self.assertIn("neo4j_seed", result[0]["retrieval_sources"])

    def test_ignores_records_without_event_ids(self):
        self.assertEqual(fuse_evidence([{"event": {}}], [{}]), [])


if __name__ == "__main__":
    unittest.main()
