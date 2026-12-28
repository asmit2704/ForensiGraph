# ForensiGraph MVP graph schema

## Core nodes

- `Host`: endpoint that produced the telemetry.
- `Event`: one normalized Sysmon record, keyed by its canonical `event_id`.
- `Process`: Sysmon process identity keyed by `ProcessGuid`.
- `User`: account string recorded in the event.
- `File`: file path observed by a Sysmon file event.
- `RegistryKey`: registry path observed by a Sysmon registry event.
- `IP`: destination IP observed by a network connection event.
- `Domain`: DNS query name observed by a DNS query event.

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

For backwards compatibility with the earlier graph representation, the builder also maintains `Process-[:CREATED]->File`, `Process-[:CONNECTS_TO]->IP`, and `Process-[:RESOLVED]->Domain` where those artifacts are present. The event-to-artifact relationship is the provenance path and should be preferred in forensic reports.

## Dataset scoping

Each Event node ingested from the current JSONL file receives `dataset_id`, a SHA-256 fingerprint of the exact input bytes. Investigation endpoints filter Events by this fingerprint. Historical Event nodes remain in the database but are not mixed into the active dataset's results.
