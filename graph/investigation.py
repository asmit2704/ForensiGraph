"""Deterministic, read-only investigation queries for the active dataset."""
from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from graph.event_model import dataset_fingerprint
from graph.neo4j_client import Neo4jClient
from graph.serialization import to_json_safe

load_dotenv()
PROJECT_ROOT = Path(__file__).resolve().parents[1]
EVENTS_FILE = Path(os.getenv("FORENSIGRAPH_EVENTS_FILE", str(PROJECT_ROOT / "data/normalized/sysmon_events.jsonl")))


class InvestigationNotFoundError(LookupError):
    pass


from graph.investigation_links import split_event_links


def active_dataset_id() -> str:
    if not EVENTS_FILE.is_file():
        raise FileNotFoundError(f"active normalized dataset not found: {EVENTS_FILE}")
    return dataset_fingerprint(EVENTS_FILE)


def _query(query: str, **params: Any) -> list[dict[str, Any]]:
    client = Neo4jClient()
    try:
        with client.driver.session() as session:
            # Normalize Neo4j temporal objects before FastAPI/Pydantic sees them.
            return [to_json_safe(record.data()) for record in session.run(query, **params)]
    finally:
        client.close()


def _decode_event(event: dict[str, Any]) -> dict[str, Any]:
    result = dict(event)
    raw = result.pop("raw_fields_json", None)
    if raw:
        try:
            result["raw_fields"] = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            result["raw_fields"] = {}
    else:
        result["raw_fields"] = {}
    return result


def graph_stats() -> dict[str, Any]:
    dataset_id = active_dataset_id()
    events = _query(
        "MATCH (e:Event {dataset_id: $dataset_id}) "
        "RETURN count(e) AS events, count(DISTINCT e.host) AS hosts",
        dataset_id=dataset_id,
    )[0]
    process_count = _query(
        "MATCH (e:Event {dataset_id: $dataset_id})-[:ASSOCIATED_WITH_PROCESS]->(p:Process) "
        "RETURN count(DISTINCT p) AS processes",
        dataset_id=dataset_id,
    )[0]["processes"]
    artifact_counts = _query(
        "MATCH (e:Event {dataset_id: $dataset_id})-[r]->(a) "
        "WHERE type(r) IN ['OBSERVED_FILE','OBSERVED_REGISTRY','OBSERVED_CONNECTION','OBSERVED_DNS_QUERY'] "
        "RETURN type(r) AS relationship, count(r) AS total ORDER BY relationship",
        dataset_id=dataset_id,
    )
    return {
        "dataset_id": dataset_id,
        "events": events["events"],
        "hosts": events["hosts"],
        "processes": process_count,
        "artifact_relationships": artifact_counts,
    }



def list_processes(limit: int = 50, name: str | None = None) -> list[dict[str, Any]]:
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    rows = _query(
        "MATCH (e:Event {dataset_id: $dataset_id})-[:ASSOCIATED_WITH_PROCESS]->(p:Process) "
        "WITH p, count(DISTINCT e) AS event_count "
        "WHERE $name IS NULL OR toLower(coalesce(p.name, '')) CONTAINS toLower($name) "
        "RETURN properties(p) AS process, p.id AS process_guid, event_count "
        "ORDER BY event_count DESC, process_guid ASC LIMIT $limit",
        dataset_id=active_dataset_id(),
        name=name,
        limit=limit,
    )
    return [{**row["process"], "active_dataset_events": row["event_count"]} for row in rows]

def get_process(process_guid: str) -> dict[str, Any]:
    rows = _query(
        "MATCH (p:Process {id: $process_guid}) "
        "OPTIONAL MATCH (e:Event {dataset_id: $dataset_id})-[:ASSOCIATED_WITH_PROCESS]->(p) "
        "RETURN properties(p) AS process, count(DISTINCT e) AS active_dataset_events",
        process_guid=process_guid,
        dataset_id=active_dataset_id(),
    )
    if not rows:
        raise InvestigationNotFoundError(f"process not found: {process_guid}")
    process = rows[0]["process"]
    if rows[0]["active_dataset_events"] == 0:
        raise InvestigationNotFoundError(f"process has no observed event in the active dataset: {process_guid}")
    process["active_dataset_events"] = rows[0]["active_dataset_events"]
    return process


def get_timeline(process_guid: str, limit: int = 200) -> list[dict[str, Any]]:
    if not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")
    rows = _query(
        "MATCH (e:Event {dataset_id: $dataset_id})-[:ASSOCIATED_WITH_PROCESS]->(p:Process {id: $process_guid}) "
        "RETURN properties(e) AS event ORDER BY e.timestamp ASC LIMIT $limit",
        dataset_id=active_dataset_id(),
        process_guid=process_guid,
        limit=limit,
    )
    return [_decode_event(row["event"]) for row in rows]


def get_event(event_id: str) -> dict[str, Any]:
    rows = _query(
        "MATCH (e:Event {id: $event_id, dataset_id: $dataset_id}) "
        "OPTIONAL MATCH (e)-[r]->(a) "
        "WHERE type(r) IN ['OBSERVED_FILE','OBSERVED_REGISTRY','OBSERVED_CONNECTION','OBSERVED_DNS_QUERY','ASSOCIATED_WITH_USER'] "
        "RETURN properties(e) AS event, collect(CASE WHEN a IS NULL THEN null ELSE "
        "{relationship: type(r), labels: labels(a), properties: properties(a)} END) AS links",
        event_id=event_id,
        dataset_id=active_dataset_id(),
    )
    if not rows:
        raise InvestigationNotFoundError(f"event not found in active dataset: {event_id}")
    artifacts, associated_users = split_event_links([
        {"event_id": event_id, "links": rows[0]["links"]}
    ])
    return {
        "event": _decode_event(rows[0]["event"]),
        "artifacts": artifacts,
        "associated_users": associated_users,
    }


def investigate_process(process_guid: str, limit: int = 200) -> dict[str, Any]:
    process = get_process(process_guid)
    events = get_timeline(process_guid, limit=limit)
    if not events:
        raise InvestigationNotFoundError(f"no events found for process in the active dataset: {process_guid}")

    event_type_counts = dict(sorted(Counter(event.get("event_type", "UNKNOWN") for event in events).items()))
    event_ids = [event["id"] for event in events]
    link_rows = _query(
        "MATCH (e:Event {dataset_id: $dataset_id})-[r]->(a) "
        "WHERE e.id IN $event_ids AND type(r) IN "
        "['OBSERVED_FILE','OBSERVED_REGISTRY','OBSERVED_CONNECTION','OBSERVED_DNS_QUERY','ASSOCIATED_WITH_USER'] "
        "RETURN e.id AS event_id, collect({relationship: type(r), labels: labels(a), properties: properties(a)}) AS links",
        dataset_id=active_dataset_id(),
        event_ids=event_ids,
    )
    artifacts, associated_users = split_event_links(link_rows)

    return {
        "finding": "Deterministic evidence summary. This result describes observed telemetry and does not by itself determine maliciousness.",
        "dataset_id": active_dataset_id(),
        "process": process,
        "event_count_returned": len(events),
        "event_type_counts": event_type_counts,
        "timeline": events,
        "artifacts": artifacts,
        "associated_users": associated_users,
        "limitations": [
            "Only events associated with this process in the active normalized dataset are included.",
            "Missing telemetry does not prove that an activity did not occur.",
            "No automatic maliciousness verdict or MITRE ATT&CK inference is performed.",
        ],
    }
