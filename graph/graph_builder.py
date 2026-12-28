"""Idempotent, evidence-preserving Sysmon-to-Neo4j ingestion."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from graph.event_model import chunks, dataset_fingerprint, load_jsonl
from graph.neo4j_client import Neo4jClient

load_dotenv()
PROJECT_ROOT = Path(__file__).resolve().parents[1]
INPUT_FILE = Path(os.getenv("FORENSIGRAPH_EVENTS_FILE", str(PROJECT_ROOT / "data/normalized/sysmon_events.jsonl")))
BATCH_SIZE = int(os.getenv("FORENSIGRAPH_INGEST_BATCH_SIZE", "200"))

CONSTRAINTS = [
    "CREATE CONSTRAINT event_id IF NOT EXISTS FOR (n:Event) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT process_id IF NOT EXISTS FOR (n:Process) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT host_id IF NOT EXISTS FOR (n:Host) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT user_id IF NOT EXISTS FOR (n:User) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT file_id IF NOT EXISTS FOR (n:File) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT ip_id IF NOT EXISTS FOR (n:IP) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT domain_id IF NOT EXISTS FOR (n:Domain) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT registry_key_id IF NOT EXISTS FOR (n:RegistryKey) REQUIRE n.id IS UNIQUE",
]

BASE_QUERY = """
UNWIND $rows AS row
MERGE (h:Host {id: row.host_id})
SET h.name = row.host_id
MERGE (e:Event {id: row.event_props.id})
SET e += row.event_props
MERGE (h)-[:RECORDED]->(e)
FOREACH (proc IN CASE WHEN row.process_props IS NULL THEN [] ELSE [row.process_props] END |
    MERGE (p:Process {id: proc.id})
    SET p += proc
    MERGE (h)-[:OBSERVED]->(p)
    MERGE (p)-[:GENERATED]->(e)
    MERGE (e)-[:ASSOCIATED_WITH_PROCESS]->(p)
)
"""

USER_QUERY = """
UNWIND $rows AS row
WITH row WHERE row.user_id IS NOT NULL
MATCH (e:Event {id: row.user_event_id})
MERGE (u:User {id: row.user_id})
MERGE (e)-[:ASSOCIATED_WITH_USER]->(u)
"""

PARENT_QUERY = """
UNWIND $rows AS row
WITH row WHERE row.parent_guid IS NOT NULL AND row.process_guid IS NOT NULL
MATCH (child:Process {id: row.process_guid})
MERGE (parent:Process {id: row.parent_guid})
ON CREATE SET parent.placeholder = true
MERGE (parent)-[:SPAWNS]->(child)
"""

ARTIFACT_QUERIES = {
    "file_artifact": """
    UNWIND $rows AS row
    MATCH (e:Event {id: row.event_id})
    MERGE (a:File {id: row.artifact_id})
    SET a.path = row.path, a.host = row.host
    MERGE (e)-[:OBSERVED_FILE]->(a)
    WITH row, e, a
    OPTIONAL MATCH (p:Process {id: e.process_guid})
    FOREACH (_ IN CASE WHEN p IS NULL THEN [] ELSE [1] END |
        MERGE (p)-[:CREATED]->(a)
    )
    """,
    "registry_artifact": """
    UNWIND $rows AS row
    MATCH (e:Event {id: row.event_id})
    MERGE (a:RegistryKey {id: row.artifact_id})
    SET a.path = row.path, a.details = row.details, a.host = row.host
    MERGE (e)-[:OBSERVED_REGISTRY]->(a)
    """,
    "ip_artifact": """
    UNWIND $rows AS row
    MATCH (e:Event {id: row.event_id})
    MERGE (a:IP {id: row.artifact_id})
    SET a.address = row.address, a.port = row.port, a.host = row.host
    MERGE (e)-[observed:OBSERVED_CONNECTION]->(a)
    SET observed.destination_port = row.port
    WITH row, e, a
    OPTIONAL MATCH (p:Process {id: e.process_guid})
    FOREACH (_ IN CASE WHEN p IS NULL THEN [] ELSE [1] END |
        MERGE (p)-[connection:CONNECTS_TO]->(a)
        SET connection.destination_port = row.port
    )
    """,
    "domain_artifact": """
    UNWIND $rows AS row
    MATCH (e:Event {id: row.event_id})
    MERGE (a:Domain {id: row.artifact_id})
    SET a.name = row.name, a.host = row.host, a.results = row.results
    MERGE (e)-[:OBSERVED_DNS_QUERY]->(a)
    WITH row, e, a
    OPTIONAL MATCH (p:Process {id: e.process_guid})
    FOREACH (_ IN CASE WHEN p IS NULL THEN [] ELSE [1] END |
        MERGE (p)-[:RESOLVED]->(a)
    )
    """,
}


class GraphBuilder:
    """Loads the active normalized dataset without deleting historical graph data."""

    def __init__(self, input_file: Path = INPUT_FILE, batch_size: int = BATCH_SIZE):
        if batch_size < 1:
            raise ValueError("batch_size must be positive")
        self.input_file = Path(input_file)
        self.batch_size = batch_size
        self.client = Neo4jClient()

    def _write(self, query: str, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        with self.client.driver.session() as session:
            for batch in chunks(rows, self.batch_size):
                session.execute_write(lambda tx, values=batch: tx.run(query, rows=values).consume())

    def build(self) -> dict[str, Any]:
        # Validate all input and compute its identity before creating graph records.
        dataset_id = dataset_fingerprint(self.input_file)
        rows = load_jsonl(self.input_file, dataset_id)

        with self.client.driver.session() as session:
            for constraint in CONSTRAINTS:
                session.run(constraint).consume()

        self._write(BASE_QUERY, rows)
        self._write(USER_QUERY, rows)
        self._write(PARENT_QUERY, rows)

        artifact_counts: dict[str, int] = {}
        for key, query in ARTIFACT_QUERIES.items():
            artifact_rows = [row[key] for row in rows if row.get(key)]
            self._write(query, artifact_rows)
            artifact_counts[key] = len(artifact_rows)

        result = {
            "status": "completed",
            "dataset_id": dataset_id,
            "input_file": str(self.input_file),
            "events_loaded": len(rows),
            "events_with_process_guid": sum(row["process_props"] is not None for row in rows),
            "events_without_process_guid": sum(row["process_props"] is None for row in rows),
            "artifact_events": artifact_counts,
            "idempotent": True,
            "historical_data_deleted": False,
        }
        print(json.dumps(result, indent=2))
        return result

    def close(self) -> None:
        self.client.close()


def main() -> None:
    builder = GraphBuilder()
    try:
        builder.build()
    finally:
        builder.close()


if __name__ == "__main__":
    main()
