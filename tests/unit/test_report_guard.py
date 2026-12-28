import unittest
from rag.report_guard import assess_model_answer, build_observation_only_answer


class ReportGuardTests(unittest.TestCase):
    def test_blocks_unsupported_technique_and_high_impact_claims(self):
        citations = {"all_citations_valid": True}
        techniques = {"unsupported_technique_ids": ["T1562.003"]}
        result = assess_model_answer(
            "This is a confirmed critical security incident. The attacker disabled certificate validation with T1562.003.",
            citations,
            techniques,
        )
        self.assertEqual(result["status"], "blocked")
        self.assertTrue(result["model_output_suppressed"])
        self.assertIn("unsupported_mitre_technique_ids", result["reasons"])

    def test_observation_answer_does_not_claim_maliciousness(self):
        evidence = [{"event_id": "sysmon-550480", "event": {
            "event_id": "sysmon-550480", "source_event_record_id": 550480,
            "timestamp": "2026-10-07T06:05:42Z", "event_type": "REGISTRY_CREATE",
            "process_name": "powershell.exe", "process_id": 19260,
            "registry_object": r"HKLM\SOFTWARE\Microsoft\SystemCertificates\Disallowed",
            "mitre_technique": None,
        }}]
        answer = build_observation_only_answer(evidence, "unsupported_mitre_technique_ids")
        self.assertIn("sysmon-550480", answer)
        self.assertIn("Not established", answer)
        self.assertIn("do not independently establish an attacker", answer)


if __name__ == "__main__":
    unittest.main()
