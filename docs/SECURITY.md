# Security and Evidence Handling

## Scope

ForensiGraph is an MVP for controlled endpoint telemetry investigation. This document describes baseline handling considerations; it is not a security certification or a claim that the application has undergone a complete penetration test.

## Sensitive data

Sysmon records and investigation outputs may contain:
- Usernames and domain names.
- Hostnames and internal network addresses.
- Process command lines and executable paths.
- File and registry paths.
- DNS queries and network destinations.
- Hashes and other endpoint identifiers.

Treat raw XML/EVTX, normalized JSONL, graph exports, database backups, screenshots, and investigation reports as potentially sensitive evidence.

## Repository hygiene

- Never commit `.env`, passwords, API keys, private keys, or database credentials.
- Keep raw telemetry and private datasets out of Git.
- Sanitize hostnames, usernames, paths, addresses, and command lines before sharing samples.
- Review all staged files before committing.
- Do not publish database dumps or investigation exports without authorization.

## Credentials and Neo4j

Neo4j credentials must be supplied through local environment configuration and must not be embedded in source control. The checked-in Docker Compose configuration must use an environment-variable-based password rather than a fixed default before the project is exposed or distributed. Rotate any credential that has previously been committed or shared.

Keep Neo4j ports 7474 and 7687 restricted to trusted local or administrative networks. Do not expose the database directly to the public internet.

## API exposure

The current FastAPI application does not implement user authentication or role-based authorization. Bind it to localhost for local development. If deployed on a network, place it behind an authenticated access layer and restrict network access.

## Evidence integrity and interpretation

The graph builder fingerprints the normalized input file using SHA-256 and attaches the resulting dataset ID to Event nodes. This supports dataset identification and query scoping. It does not by itself prove source authenticity, chain of custody, or that the source endpoint was uncompromised.

Preserve original evidence separately, restrict write access, record collection metadata, and use documented acquisition procedures when evidentiary admissibility matters.

## Safe operation

Only collect telemetry from systems for which collection is authorized. Use a dedicated test database for integration tests. Protect database backups and exported investigation results with access controls and encryption appropriate to the environment.
