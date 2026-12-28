import json
import tempfile
import unittest
from pathlib import Path

from rag.evidence_validator import EvidenceValidator


class EvidenceValidatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "events.jsonl"
        rows = [
            {"event_id": "sysmon-550480", "source_event_record_id": 550480,
             "event_type": "REGISTRY_CREATE", "mitre_technique": None},
            {"event_id": "sysmon-550481", "source_event_record_id": 550481,
             "event_type": "REGISTRY_CREATE", "mitre_technique": None},
            {"event_id": "sysmon-550482", "source_event_record_id": 550482,
             "event_type": "REGISTRY_CREATE", "mitre_technique": None},
        ]
        self.path.write_text("".join(json.dumps(x) + "\n" for x in rows), encoding="utf-8")
        self.validator = EvidenceValidator(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def test_accepts_active_event_and_rejects_stale_graph_event(self):
        result = self.validator.validate([
            {"event_id": "sysmon-550480", "event": {"id": "sysmon-550480"}},
            {"event_id": "sysmon-999999", "event": {"id": "sysmon-999999"}},
        ])
        self.assertEqual(result["accepted_event_ids"], ["sysmon-550480"])
        self.assertEqual(result["rejected_event_ids"], ["sysmon-999999"])
        self.assertEqual(result["evidence"][0]["event"]["event_type"], "REGISTRY_CREATE")

    def test_detects_canonical_and_numeric_range_citations(self):
        result = self.validator.validate_answer_citations(
            "Sysmon IDs 550480-550482; details [sysmon-550480].",
            {"sysmon-550480", "sysmon-550481", "sysmon-550482"},
        )
        self.assertTrue(result["all_citations_valid"])
        self.assertEqual(set(result["cited_event_ids"]), {"sysmon-550480", "sysmon-550481", "sysmon-550482"})

    def test_missing_citations_do_not_pass(self):
        result = self.validator.validate_answer_citations("No event references here.", {"sysmon-550480"})
        self.assertFalse(result["all_citations_valid"])
        self.assertEqual(result["citation_count"], 0)

    def test_rejects_citation_not_in_retrieved_evidence(self):
        result = self.validator.validate_answer_citations("Sysmon Event ID 550481", {"sysmon-550480"})
        self.assertFalse(result["all_citations_valid"])
        self.assertEqual(result["invalid_event_ids"], ["sysmon-550481"])

    def test_unsupported_technique_is_reported(self):
        result = self.validator.validate_answer_techniques(
            "This is T1562.003.",
            [{"event": {"mitre_technique": None}}],
        )
        self.assertEqual(result["unsupported_technique_ids"], ["T1562.003"])


if __name__ == "__main__":
    unittest.main()
