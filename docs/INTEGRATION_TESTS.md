# ForensiGraph live integration tests

The live integration suite validates the ingestion-to-investigation path against
the Neo4j instance configured through the project's `.env` file.

## Prerequisites

- Neo4j is running and reachable using `NEO4J_URI`, `NEO4J_USERNAME`, and
  `NEO4J_PASSWORD`.
- Python dependencies from `requirements.txt` are installed.
- Run commands from the ForensiGraph project root.

## Run

Windows CMD:

```cmd
set "RUN_NEO4J_INTEGRATION=1"
python -m unittest tests.integration.test_forensigraph_pipeline -v
```

Disable the live suite again in the same CMD window:

```cmd
set "RUN_NEO4J_INTEGRATION="
```

The suite creates a small synthetic dataset with unique event, process, host,
user, file, and domain identifiers. It checks idempotent ingestion, process
timeline and artifact retrieval, parent-child `SPAWNS` linkage, and raw event
plus user-link retrieval.

Cleanup is limited to nodes created by the test fixture. The test does not
delete or reset existing graph data. Nevertheless, run it against a development
or test Neo4j database rather than a production evidence store.

The normal unit suite remains independent of Neo4j:

```cmd
python -m unittest discover -s tests\unit -v
```
