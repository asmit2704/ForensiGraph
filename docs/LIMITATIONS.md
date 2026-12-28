# Limitations

## Telemetry coverage

ForensiGraph depends on the Sysmon events collected and supplied to it. Missing, disabled, misconfigured, delayed, or tampered telemetry can result in incomplete investigations. Absence of an event in the dataset does not prove that the activity did not occur.

The current parser maps a defined set of Sysmon event IDs. It is not a universal Windows event parser and does not cover every possible event source or provider.

## Detection and conclusions

The current investigation API returns deterministic evidence summaries. It does not independently classify a process as malicious or benign, calculate a validated risk score, or guarantee detection of an attack.

A network connection event records observed connection telemetry. It does not prove that an application-layer exchange completed successfully.

## Identity and graph scope

Process relationships depend on identifiers and parent metadata present in source events. Missing process GUIDs or parent information can prevent complete lineage reconstruction.

Dataset scoping is implemented through a fingerprint on Event nodes. It is not a multi-tenant access-control boundary. Process and artifact entities can be shared across datasets.

## Security and deployment

The API does not currently implement authentication or role-based authorization. The MVP is intended for controlled local/lab use, not direct public exposure.

The project does not provide a complete chain-of-custody system, signed evidence packages, tamper-evident audit log, or formal forensic acquisition workflow.

## Performance and scale

The current implementation has not been accompanied by a published large-scale performance benchmark. Ingestion batch size and query behavior should be evaluated against representative datasets before production use.

## Future work

Potential future work, outside the current MVP scope, includes stronger access control, formal evidence acquisition and audit mechanisms, broader telemetry coverage, validated detection logic, multi-tenant isolation, and reproducible performance evaluation.
