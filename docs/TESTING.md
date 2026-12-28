# Testing

## Test layers

The repository contains unit tests under `tests/unit`, environment/schema tests under `tests`, and Neo4j integration tests under `tests/integration`.

### Unit tests

Unit tests cover canonical event preparation, timestamp validation, dataset fingerprinting, JSONL validation, graph serialization, investigation-link handling, evidence validation/fusion, metrics, and report guards.

Run:

```cmd
python -m unittest discover -s tests -v
```

### Integration tests

Integration tests exercise the graph pipeline against a running Neo4j service. They require a dedicated test Neo4j instance and the project's Neo4j environment variables.

Run:

```cmd
set "RUN_NEO4J_INTEGRATION=1"
python -m unittest tests.integration.test_forensigraph_pipeline -v
```

Do not run integration tests against a production evidence database. Confirm the test's cleanup and isolation behavior before using a shared database.

## Recorded development validation

The development run recorded for this MVP completed:
- 26 unit tests successfully.
- 4 Neo4j integration tests successfully.
- Python compilation check successfully.
- Controlled six-event Sysmon demo ingestion.
- API checks for health, readiness, graph statistics, process details, timeline, investigation summary, and event lookups.

These results describe the recorded development environment and should be rerun after material code or dependency changes. They are not a performance benchmark or independent security audit.

## Manual smoke test

1. Start Neo4j.
2. Configure `.env`.
3. Select a sanitized normalized JSONL dataset with `FORENSIGRAPH_EVENTS_FILE`, if not using the default.
4. Run `python -m graph.graph_builder`.
5. Start the API with `python -m uvicorn api.main:app --host 127.0.0.1 --port 8000`.
6. Check `/health` and `/ready`.
7. Inspect `/graph/stats`.
8. Select a process GUID from `/processes` and query its timeline and investigation endpoints.

Record the dataset fingerprint and test dataset identity when capturing reproducible results. Do not publish raw endpoint evidence in screenshots or logs.
