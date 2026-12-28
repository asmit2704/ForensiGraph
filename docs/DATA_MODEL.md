# Data Model

## Canonical event

`normalization.schemas.CanonicalEvent` is the Pydantic representation of a normalized Sysmon event.

| Field | Meaning |
|---|---|
| `event_id` | Stable identifier for the source event |
| `timestamp` | Event timestamp |
| `event_type` | Normalized event category |
| `host` | Endpoint that generated the event |
| `user` | User/account value, when present |
| `process_guid` | Sysmon process GUID, when present |
| `parent_process_guid` | Parent process GUID, when present |
| `process_name`, `process_id` | Process name and PID |
| `parent_process`, `parent_pid` | Parent process name and PID |
| `command_line`, `parent_command_line` | Process command-line values |
| `image_path` | Process image path |
| `hash` | Source-provided image hash string |
| `source` | Telemetry source, normally Sysmon |
| `event_id_source` | Original Sysmon Event ID |
| `destination_ip`, `destination_port` | Destination network information |
| `source_ip`, `source_port` | Source network information |
| `destination_domain` | Domain value, when available |
| `file_path` | File path observed by an event |
| `registry_object`, `registry_details` | Registry evidence |
| `dns_query`, `dns_results` | DNS query and result data |
| `mitre_technique` | Optional field in the canonical schema; not an automatic inference |
| `raw_fields` | Original parsed event fields |

Optional fields may be absent depending on the Sysmon event type and source record.

## Neo4j node labels

| Label | Identity | Purpose |
|---|---|---|
| `Host` | Host ID/name | Endpoint that recorded telemetry |
| `Event` | Event ID | Normalized Sysmon record |
| `Process` | Process GUID | Process identity and metadata |
| `User` | User string | Account associated with an event |
| `File` | Normalized file artifact ID | Observed file path |
| `RegistryKey` | Registry artifact ID | Observed registry path and details |
| `IP` | IP artifact ID | Destination IP and port |
| `Domain` | Domain artifact ID | DNS query name and results |

Uniqueness constraints are created for the node identity properties by the graph builder.

## Core relationships

- `Host-[:RECORDED]->Event`
- `Host-[:OBSERVED]->Process`
- `Process-[:GENERATED]->Event`
- `Event-[:ASSOCIATED_WITH_PROCESS]->Process`
- `Event-[:ASSOCIATED_WITH_USER]->User`
- `Process-[:SPAWNS]->Process`
- `Event-[:OBSERVED_FILE]->File`
- `Event-[:OBSERVED_REGISTRY]->RegistryKey`
- `Event-[:OBSERVED_CONNECTION]->IP`
- `Event-[:OBSERVED_DNS_QUERY]->Domain`

Compatibility relationships are also maintained for selected artifact types:

- `Process-[:CREATED]->File`
- `Process-[:CONNECTS_TO]->IP`
- `Process-[:RESOLVED]->Domain`

The event-to-artifact relationship should be preferred when reporting provenance because it links the artifact to the specific event that observed it.

## Dataset scoping

Each ingested Event receives a `dataset_id`, calculated as the SHA-256 digest of the exact normalized JSONL file bytes. API investigation queries filter events using the fingerprint of the currently configured active file.

This is dataset-level scoping, not a complete multi-tenant authorization model. Process and artifact node identities are shared graph entities and should not be treated as tenant-isolated records.

## Artifact interpretation

An artifact relationship records what the source telemetry observed. For example, `OBSERVED_CONNECTION` records a network connection event and its destination IP. It does not independently prove that an application-layer session completed or that a remote service returned a successful response.
