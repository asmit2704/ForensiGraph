# API Documentation

## Base URL

Local development default:

`http://127.0.0.1:8000`

Interactive OpenAPI documentation:

`http://127.0.0.1:8000/docs`

## Endpoints

### `GET /health`

Returns API process health.

Example response:

```json
{
  "status": "ok",
  "service": "forensigraph-api"
}
```

### `GET /ready`

Checks that the configured normalized event file exists and that Neo4j connectivity can be verified. Returns readiness state, missing files, service states, and dependency errors.

### `GET /graph/stats`

Returns graph statistics for the active dataset. A database/query failure is reported as HTTP 503.

### `GET /processes`

Lists processes observed in the active dataset.

Query parameters:
- `limit`: integer from 1 to 500, default 50.
- `name`: optional process-name filter, maximum 128 characters.

### `GET /processes/{process_guid}`

Returns process properties and the number of events associated with that process in the active dataset. Returns HTTP 404 if the process is not found or has no event in the active dataset.

### `GET /processes/{process_guid}/timeline`

Returns chronological events associated with a process.

Query parameter:
- `limit`: integer from 1 to 1000, default 200.

Returns HTTP 404 when no active-dataset events are found for the process, HTTP 422 for an invalid limit, and HTTP 503 for a query/dependency failure.

### `GET /events/{event_id}`

Returns the normalized event and linked artifacts/user associations for the active dataset. Returns HTTP 404 if the event is not found in that dataset.

### `GET /investigations/process/{process_guid}`

Returns a deterministic evidence summary containing:
- Finding description and active dataset ID.
- Process details.
- Number of events returned and event-type counts.
- Chronological event timeline.
- Linked artifacts.
- Associated users.
- Explicit interpretation limitations.

Query parameter:
- `limit`: integer from 1 to 1000, default 200.

This endpoint does not produce a maliciousness verdict.

## Error handling

- `404`: requested event or process evidence was not found in the active dataset.
- `422`: invalid query parameter or investigation input.
- `503`: Neo4j or another required service/query failed.
- `200`: request completed successfully.

Exact response schemas and examples can be inspected through the generated OpenAPI specification at `/openapi.json`.
