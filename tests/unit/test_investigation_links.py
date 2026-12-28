import unittest

from graph.investigation_links import split_event_links


class InvestigationLinkClassificationTests(unittest.TestCase):
    def test_user_associations_are_not_counted_as_artifacts(self):
        rows = [{
            "event_id": "sysmon-550404",
            "links": [
                {
                    "relationship": "OBSERVED_REGISTRY",
                    "labels": ["RegistryKey"],
                    "properties": {"id": "registry:test", "path": "HKLM\\Software\\Example"},
                },
                {
                    "relationship": "ASSOCIATED_WITH_USER",
                    "labels": ["User"],
                    "properties": {"id": "ASMIT\\asmit"},
                },
            ],
        }]

        artifacts, users = split_event_links(rows)

        self.assertEqual(len(artifacts), 1)
        self.assertEqual(artifacts[0]["relationship"], "OBSERVED_REGISTRY")
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["user"]["properties"]["id"], "ASMIT\\asmit")

    def test_multiple_artifact_types_remain_artifacts(self):
        rows = [{
            "event_id": "sysmon-1",
            "links": [
                {"relationship": "OBSERVED_FILE", "labels": ["File"], "properties": {"id": "file:1"}},
                {"relationship": "OBSERVED_CONNECTION", "labels": ["IP"], "properties": {"id": "ip:1"}},
                {"relationship": "OBSERVED_DNS_QUERY", "labels": ["Domain"], "properties": {"id": "domain:1"}},
            ],
        }]

        artifacts, users = split_event_links(rows)

        self.assertEqual(len(artifacts), 3)
        self.assertEqual(users, [])

    def test_empty_and_null_links_are_ignored(self):
        artifacts, users = split_event_links([
            {"event_id": "sysmon-1", "links": [None]}
        ])
        self.assertEqual(artifacts, [])
        self.assertEqual(users, [])


if __name__ == "__main__":
    unittest.main()
