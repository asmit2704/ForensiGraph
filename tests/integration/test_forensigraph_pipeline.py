"""Live Neo4j integration tests for the ForensiGraph ingestion/investigation path.

Run explicitly against the Neo4j instance configured in .env:
    set RUN_NEO4J_INTEGRATION=1
    python -m unittest tests.integration.test_forensigraph_pipeline -v

The test creates uniquely named fixture nodes and removes only those nodes in
tearDownClass. It does not clear or reset the database.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

_ENABLED = os.getenv("RUN_NEO4J_INTEGRATION") == "1"


@unittest.skipUnless(
    _ENABLED,
    "live Neo4j test disabled; set RUN_NEO4J_INTEGRATION=1 to enable",
)
class ForensiGraphPipelineIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from graph.neo4j_client import Neo4jClient

        cls.token = uuid.uuid4().hex
        cls.host = f"FG-INTEGRATION-{cls.token[:12]}"
        cls.user = f"FG-INTEGRATION-USER-{cls.token[:12]}"
        cls.parent_guid = f"{{FG-PARENT-{cls.token}}}"
        cls.child_guid = f"{{FG-CHILD-{cls.token}}}"
        cls.file_path = f"C:\\ForensiGraphIntegration\\{cls.token}\\evidence.txt"
        cls.domain = f"{cls.token}.integration.invalid"
        cls.ip = "192.0.2.123"
        cls.event_ids = [f"fg-integration-{cls.token}-{i}" for i in range(4)]

        cls.temp_dir = tempfile.TemporaryDirectory(prefix="forensigraph-integration-")
        cls.events_file = Path(cls.temp_dir.name) / "events.jsonl"
        events = [
            {
                "event_id": cls.event_ids[0],
                "timestamp": "2026-12-28T10:00:00Z",
                "event_type": "PROCESS_CREATE",
                "host": cls.host,
                "source": "Sysmon",
                "process_guid": cls.parent_guid,
                "process_id": 1001,
                "process_name": "powershell.exe",
                "command_line": "powershell.exe -NoProfile",
                "user": cls.user,
                "raw_fields": {"fixture": "parent-process"},
            },
            {
                "event_id": cls.event_ids[1],
                "timestamp": "2026-12-28T10:00:01Z",
                "event_type": "PROCESS_CREATE",
                "host": cls.host,
                "source": "Sysmon",
                "process_guid": cls.child_guid,
                "parent_process_guid": cls.parent_guid,
                "process_id": 1002,
                "process_name": "cmd.exe",
                "command_line": "cmd.exe /c echo integration",
                "user": cls.user,
                "raw_fields": {"fixture": "child-process"},
            },
            {
                "event_id": cls.event_ids[2],
                "timestamp": "2026-12-28T10:00:02Z",
                "event_type": "FILE_CREATE",
                "host": cls.host,
                "source": "Sysmon",
                "process_guid": cls.child_guid,
                "process_id": 1002,
                "process_name": "cmd.exe",
                "file_path": cls.file_path,
                "user": cls.user,
                "raw_fields": {"fixture": "file-create"},
            },
            {
                "event_id": cls.event_ids[3],
                "timestamp": "2026-12-28T10:00:03Z",
                "event_type": "DNS_QUERY",
                "host": cls.host,
                "source": "Sysmon",
                "process_guid": cls.child_guid,
                "process_id": 1002,
                "process_name": "cmd.exe",
                "dns_query": cls.domain,
                "dns_results": cls.ip,
                "user": cls.user,
                "raw_fields": {"fixture": "dns-query"},
            },
        ]
        cls.events_file.write_text(
            "".join(json.dumps(event) + "\n" for event in events),
            encoding="utf-8",
        )

        cls.dataset_id = None
        cls.client = Neo4jClient()
        if not cls.client.verify_connection():
            cls.client.close()
            cls.temp_dir.cleanup()
            raise RuntimeError("Neo4j integration target did not pass connection verification")

        from graph.graph_builder import GraphBuilder

        builder = GraphBuilder(input_file=cls.events_file, batch_size=2)
        try:
            result = builder.build()
        finally:
            builder.close()
        cls.dataset_id = result["dataset_id"]
        if result["events_loaded"] != 4:
            raise AssertionError(f"expected 4 fixture events, got {result['events_loaded']}")

    @classmethod
    def tearDownClass(cls) -> None:
        if getattr(cls, "client", None):
            try:
                owned_ids = [
                    cls.parent_guid,
                    cls.child_guid,
                    cls.user,
                    cls.host,
                    f"file:{cls.file_path.casefold()}",
                    f"domain:{cls.domain.casefold()}",
                ]
                with cls.client.driver.session() as session:
                    session.execute_write(
                        lambda tx: tx.run(
                            "MATCH (n) WHERE n.dataset_id = $dataset_id DETACH DELETE n",
                            dataset_id=cls.dataset_id,
                        ).consume()
                    )
                    session.execute_write(
                        lambda tx: tx.run(
                            "MATCH (n) WHERE n.id IN $owned_ids DETACH DELETE n",
                            owned_ids=owned_ids,
                        ).consume()
                    )
            finally:
                cls.client.close()
        if getattr(cls, "temp_dir", None):
            cls.temp_dir.cleanup()

    def test_ingestion_is_idempotent_and_preserves_fixture_scope(self) -> None:
        from graph.graph_builder import GraphBuilder

        builder = GraphBuilder(input_file=self.events_file, batch_size=2)
        try:
            result = builder.build()
        finally:
            builder.close()

        self.assertEqual(result["dataset_id"], self.dataset_id)
        self.assertEqual(result["events_loaded"], 4)
        self.assertTrue(result["idempotent"])
        self.assertFalse(result["historical_data_deleted"])

        with self.client.driver.session() as session:
            count = session.run(
                "MATCH (e:Event {dataset_id: $dataset_id}) RETURN count(e) AS total",
                dataset_id=self.dataset_id,
            ).single()["total"]
        self.assertEqual(count, 4)

    def test_process_investigation_returns_timeline_and_artifacts(self) -> None:
        from graph import investigation

        with patch.object(investigation, "EVENTS_FILE", self.events_file):
            result = investigation.investigate_process(self.child_guid, limit=20)

        self.assertEqual(result["dataset_id"], self.dataset_id)
        self.assertEqual(result["event_count_returned"], 3)
        self.assertEqual(
            result["event_type_counts"],
            {"DNS_QUERY": 1, "FILE_CREATE": 1, "PROCESS_CREATE": 1},
        )
        self.assertEqual(
            [event["id"] for event in result["timeline"]],
            self.event_ids[1:],
        )
        artifact_ids = {
            item["properties"]["id"]
            for item in result["artifacts"]
        }
        self.assertIn(f"file:{self.file_path.casefold()}", artifact_ids)
        self.assertIn(f"domain:{self.domain.casefold()}", artifact_ids)

    def test_parent_child_spawn_relationship_is_created(self) -> None:
        with self.client.driver.session() as session:
            relationship = session.run(
                """
                MATCH (parent:Process {id: $parent})-[r:SPAWNS]->(child:Process {id: $child})
                RETURN type(r) AS relationship
                """,
                parent=self.parent_guid,
                child=self.child_guid,
            ).single()
        self.assertIsNotNone(relationship)
        self.assertEqual(relationship["relationship"], "SPAWNS")

    def test_event_lookup_returns_raw_fields_and_user_link(self) -> None:
        from graph import investigation

        with patch.object(investigation, "EVENTS_FILE", self.events_file):
            result = investigation.get_event(self.event_ids[2])

        self.assertEqual(result["event"]["raw_fields"]["fixture"], "file-create")
        self.assertEqual(result["event"]["dataset_id"], self.dataset_id)
        self.assertTrue(
            any(
                item.get("user", {}).get("properties", {}).get("id") == self.user
                for item in result["associated_users"]
            )
        )


if __name__ == "__main__":
    unittest.main()
