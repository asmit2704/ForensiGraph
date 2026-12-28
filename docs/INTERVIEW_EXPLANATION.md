# ForensiGraph - Interview Notes

## One-line description

ForensiGraph is a Windows endpoint DFIR tool that normalizes Sysmon telemetry, stores evidence relationships in Neo4j, and exposes deterministic process investigations and timelines through FastAPI.

## Problem

Endpoint telemetry is commonly inspected as separate event records. Investigators need to correlate process activity with files, registry paths, network destinations, users, and timestamps.

## Solution

ForensiGraph parses Sysmon XML, validates each record into a canonical event schema, and ingests the event and its associated entities into Neo4j. An investigator can query a process, inspect its chronological events, and trace each artifact back to the exact Event node.

## Technical components

- Python: collection, normalization, graph ingestion, investigation logic.
- Sysmon: Windows endpoint telemetry.
- Pydantic: canonical event validation.
- Neo4j/Cypher: entity relationships and evidence traversal.
- FastAPI: read-only investigation endpoints and Swagger UI.

## Design choices worth explaining

1. **Why Neo4j?** The investigation involves connected entities and relationships, such as a process generating an event that observed a file or network connection. A graph makes these relationships explicit and queryable.
2. **Why preserve Event nodes?** The system needs provenance. A process-to-file association without the event that supports it is weaker evidence. Event-to-artifact edges preserve the record-level source.
3. **Why dataset fingerprints?** A SHA-256 fingerprint identifies the exact normalized input snapshot. API queries can be scoped to the active dataset instead of mixing in historical graph records.
4. **Why deterministic reports?** A forensic result should be reproducible and tied to evidence. The MVP does not ask an LLM to invent an incident narrative or infer an attack from generic registry activity.
5. **Why FastAPI?** It provides a small, testable interface for process lookup, evidence lookup, statistics, and timelines.

## What not to claim

- Do not claim the system detects all attacks.
- Do not claim every PowerShell or registry event is malicious.
- Do not claim MITRE techniques are automatically identified.
- Do not claim complete attack-chain reconstruction from a dataset without process-creation telemetry.
- Do not report accuracy or performance improvements without a documented evaluation dataset and reproducible measurements.

## Three-minute demo

1. Show a raw Sysmon event and the corresponding canonical JSONL record.
2. Show the Event node and its process/artifact relationships in Neo4j Browser.
3. Use Swagger UI to list processes, open a process timeline, and inspect one event's evidence artifacts.

## Known dataset limitation

The current dataset snapshot contains 997 events, heavily weighted toward registry activity. It has 986 REGISTRY_CREATE, 8 REGISTRY_VALUE_SET, 2 FILE_CREATE, and 1 NETWORK_CONNECT records, but no PROCESS_CREATE or DNS_QUERY records. The demo should be described as registry-focused until additional controlled telemetry is collected.
