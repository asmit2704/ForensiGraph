# ForensiGraph

ForensiGraph is an evidence-grounded Windows endpoint investigation MVP. It converts selected Sysmon telemetry into normalized events, builds a provenance-preserving graph in Neo4j, and exposes deterministic process and event investigations through a FastAPI service.

The system is designed to help an investigator trace observed process activity and related file, registry, DNS, and network artifacts. It does not independently decide whether an event or process is malicious.

## Current MVP scope

- Parse supported Windows Sysmon event records into a canonical event model.
- Validate normalized JSONL records before graph ingestion.
- Build Host, Event, Process, User, File, RegistryKey, IP, and Domain nodes in Neo4j.
- Preserve event-to-artifact provenance and process lineage relationships.
- Scope investigation queries to the active normalized dataset using a SHA-256 fingerprint.
- Expose health, readiness, graph statistics, process, timeline, event, and investigation endpoints through FastAPI.
- Run unit and Neo4j integration tests.

## Architecture

```text
Windows Sysmon telemetry
        |
        v
Collector / parser
        |
        v
Canonical Pydantic event model
        |
        v
Normalized JSONL
        |
        v
Validation + dataset SHA-256 fingerprint
        |
        v
Neo4j graph ingestion
        |
        v
FastAPI investigation endpoints
        |
        v
Process details, timelines, evidence and artifact links
```

See [Architecture](docs/ARCHITECTURE.md), [Data Model](docs/DATA_MODEL.md), and [Graph Schema](docs/GRAPH_SCHEMA.md).

## Requirements

- Windows 10/11 for the supplied batch scripts and Windows Sysmon workflow.
- Python version compatible with the pinned dependencies in `requirements.txt`.
- Docker Desktop with Docker Compose.
- Neo4j 5 container.
- Sysmon telemetry collected from an authorized Windows endpoint.

## Setup

1. Clone the repository:

   ```cmd
   git clone https://github.com/asmit2704/ForensiGraph.git
   cd ForensiGraph
   ```

2. Create and activate a virtual environment:

   ```cmd
   py -m venv .venv
   .venv\Scripts\activate
   ```

3. Install dependencies:

   ```cmd
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```

4. Create a local environment file:

   ```cmd
   copy .env.example .env
   ```

   Set `NEO4J_URI`, `NEO4J_USERNAME`, and `NEO4J_PASSWORD` in `.env`. Never commit `.env`.

5. Start Neo4j:

   ```cmd
   docker compose up -d neo4j
   ```

   Verify that the database is healthy and that the credentials in `.env` match the local Neo4j configuration. Do not expose Neo4j ports to untrusted networks.

## Ingest normalized events

The graph builder reads `data/normalized/sysmon_events.jsonl` by default. To select another normalized JSONL file:

```cmd
set "FORENSIGRAPH_EVENTS_FILE=data/normalized/your_sanitized_events.jsonl"
python -m graph.graph_builder
```

The builder validates the complete input before writing graph records, calculates a SHA-256 fingerprint of the exact input bytes, and uses idempotent `MERGE` operations. It does not delete historical graph data.

Do not commit real endpoint telemetry. Use sanitized, synthetic, or explicitly approved sample data for demonstrations.

## Run the API

```cmd
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

Open the interactive API documentation at:

`http://127.0.0.1:8000/docs`

Useful endpoints:

| Endpoint | Purpose |
|---|---|
| `GET /health` | API process health |
| `GET /ready` | Checks active event file and Neo4j connectivity |
| `GET /graph/stats` | Active dataset graph statistics |
| `GET /processes` | Lists processes observed in the active dataset |
| `GET /processes/{process_guid}` | Process details |
| `GET /processes/{process_guid}/timeline` | Chronological process events |
| `GET /events/{event_id}` | Event and linked evidence |
| `GET /investigations/process/{process_guid}` | Deterministic evidence summary |

See [API Documentation](docs/API_DOCUMENTATION.md) for query parameters and response semantics.

## Tests

Run unit tests:

```cmd
python -m unittest discover -s tests -v
```

Run Neo4j integration tests when a test Neo4j instance is available:

```cmd
set "RUN_NEO4J_INTEGRATION=1"
python -m unittest tests.integration.test_forensigraph_pipeline -v
```

The integration tests require a reachable Neo4j instance and should be run against a dedicated test database/container. See [Testing](docs/TESTING.md).

## Verified development results

The development validation recorded for this MVP includes 26 passing unit tests and 4 passing Neo4j integration tests. A controlled six-event Sysmon demo was ingested into Neo4j and queried through the API. The demo included process creation, file creation, DNS queries, and a network connection event.

These are development validation results, not an independent security certification or a benchmark claim.

## Security and privacy

Endpoint telemetry can contain usernames, hostnames, command lines, file paths, IP addresses, and other sensitive information. Keep raw telemetry, normalized production data, credentials, database volumes, and investigation exports out of public version control. Review [Security](docs/SECURITY.md) before collecting or sharing evidence.

## Limitations

ForensiGraph currently provides deterministic evidence retrieval and graph-based correlation. It is not an EDR product, does not guarantee complete telemetry, and does not produce an automatic maliciousness verdict. See [Limitations](docs/LIMITATIONS.md).

## Project status

This repository contains the focused ForensiGraph MVP implementation. Historical patches, experimental RAG/LLM modules, local datasets, and frontend work are not part of the current documented MVP scope.
