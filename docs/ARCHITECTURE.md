# Architecture

## Purpose

ForensiGraph transforms Windows Sysmon telemetry into a graph representation that supports deterministic, evidence-grounded endpoint investigation. The current MVP consists of collection/parsing, canonical normalization, graph ingestion, Neo4j storage, and a FastAPI query layer.

## Components

### 1. Sysmon collection and parsing

The collector code parses supported Sysmon event records and extracts event metadata and EventData fields. The supported event mappings include process creation (1), network connection (3), file creation (11), registry operations (12, 13, 14), and DNS query (22).

The parser maps source records into the `CanonicalEvent` Pydantic model. Timestamps are converted to timezone-aware UTC values. Process identifiers, parent process identifiers, command lines, image paths, hashes, network fields, file paths, registry paths, DNS names, and raw source fields are retained where available.

### 2. Canonical event validation

`normalization/schemas.py` defines the canonical event structure. `graph/event_model.py` validates normalized JSONL records before graph writes. Required fields are event ID, timestamp, event type, host, and source.

The loader rejects malformed records and duplicate event IDs. It requires timezone-aware timestamps and serializes nested raw fields into JSON text for Neo4j compatibility.

### 3. Dataset identity

Before ingestion, the graph builder calculates a SHA-256 fingerprint over the exact bytes of the normalized input file. This fingerprint is stored as `dataset_id` on Event nodes.

Investigation functions calculate the fingerprint of the currently configured input file and filter event queries to that active dataset. This keeps historical graph records in the database without mixing them into active-dataset investigation results.

### 4. Neo4j graph ingestion

`graph/graph_builder.py` creates uniqueness constraints and writes records in batches using Neo4j transactions and `MERGE` operations. It creates Host, Event, Process, User, File, RegistryKey, IP, and Domain nodes, plus their relationships.

The builder is designed to be idempotent for the same event and artifact identities. It does not delete historical graph data.

### 5. Investigation query layer

`graph/investigation.py` implements read-oriented queries for graph statistics, process listing, process details, process timelines, event details, and process investigations. Results are scoped to the active dataset fingerprint.

The investigation response includes the process, event count, event-type counts, chronological timeline, linked artifacts, associated users, and explicit limitations.

### 6. FastAPI interface

`api/main.py` exposes the investigation functions through HTTP endpoints. It distinguishes not-found, invalid-parameter, and service/dependency errors using HTTP status codes. The interactive OpenAPI interface is available at `/docs`.

## Data flow

```text
Sysmon records
  -> XML parser
  -> CanonicalEvent
  -> normalized JSONL
  -> validate records and compute SHA-256 dataset ID
  -> Neo4j nodes and relationships
  -> active-dataset Cypher queries
  -> FastAPI JSON responses
```

## Design properties

- Evidence provenance: artifact relationships originate from specific Event nodes.
- Dataset isolation: investigation queries filter events by the active dataset fingerprint.
- Input validation: the JSONL loader validates all records before graph writes.
- Idempotent ingestion: uniqueness constraints and `MERGE` operations prevent duplicate graph entities for stable identities.
- Historical preservation: ingestion does not delete prior graph records.
- Deterministic investigation: current API responses are based on stored telemetry and fixed query logic, not an LLM-generated verdict.

## Deployment boundary

The MVP is intended for a controlled local or lab environment. Protect the API and Neo4j services with network controls and appropriate credentials before use beyond localhost. The current API binds to the address supplied to Uvicorn; the README uses `127.0.0.1` for local execution.
