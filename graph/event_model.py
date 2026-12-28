"""Pure-Python preparation and validation for canonical Sysmon events.

This module deliberately has no Neo4j, FAISS, or LLM dependency so its
validation behavior can be tested independently.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

REQUIRED_FIELDS = ("event_id", "timestamp", "event_type", "host", "source")


def dataset_fingerprint(path: str | Path) -> str:
    """Return a stable SHA-256 identifier for the exact input file bytes."""
    source = Path(path)
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_timestamp(value: Any) -> str:
    """Validate a timestamp and return UTC ISO-8601 with a Z suffix."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"invalid timestamp {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _optional_text(event: dict[str, Any], key: str) -> str | None:
    value = event.get(key)
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def prepare_event(event: dict[str, Any], dataset_id: str) -> dict[str, Any]:
    """Validate one canonical event and turn it into Neo4j-safe row data."""
    if not isinstance(event, dict):
        raise ValueError("each JSONL record must be an object")
    for field in REQUIRED_FIELDS:
        if not _optional_text(event, field):
            raise ValueError(f"missing required field: {field}")

    event_id = str(event["event_id"]).strip()
    host = str(event["host"]).strip()
    event_type = str(event["event_type"]).strip().upper()
    timestamp = normalize_timestamp(event["timestamp"])
    process_guid = _optional_text(event, "process_guid")
    parent_guid = _optional_text(event, "parent_process_guid")
    user = _optional_text(event, "user")

    raw_fields = event.get("raw_fields") or {}
    if not isinstance(raw_fields, dict):
        raise ValueError(f"raw_fields must be an object for event {event_id}")

    # Neo4j properties must be scalar values or homogeneous scalar lists.
    # Store nested raw_fields as JSON text to retain full source detail safely.
    event_props = {
        "id": event_id,
        "dataset_id": dataset_id,
        "timestamp": timestamp,
        "event_type": event_type,
        "host": host,
        "source": str(event.get("source") or "Sysmon"),
        "source_event_record_id": event.get("source_event_record_id"),
        "event_id_source": event.get("event_id_source"),
        "user": user,
        "process_guid": process_guid,
        "process_name": _optional_text(event, "process_name"),
        "process_id": event.get("process_id"),
        "command_line": _optional_text(event, "command_line"),
        "image_path": _optional_text(event, "image_path"),
        "file_path": _optional_text(event, "file_path"),
        "destination_ip": _optional_text(event, "destination_ip"),
        "destination_port": event.get("destination_port"),
        "destination_domain": _optional_text(event, "destination_domain"),
        "dns_query": _optional_text(event, "dns_query"),
        "dns_results": _optional_text(event, "dns_results"),
        "registry_object": _optional_text(event, "registry_object"),
        "registry_details": _optional_text(event, "registry_details"),
        "hash": _optional_text(event, "hash"),
        "raw_fields_json": json.dumps(raw_fields, ensure_ascii=False, sort_keys=True),
    }

    process_props = None
    if process_guid:
        process_props = {
            "id": process_guid,
            "host": host,
            "name": _optional_text(event, "process_name"),
            "pid": event.get("process_id"),
            "image_path": _optional_text(event, "image_path"),
            "command_line": _optional_text(event, "command_line"),
            "user": user,
            "placeholder": False,
        }

    row: dict[str, Any] = {
        "host_id": host,
        "event_props": event_props,
        "process_props": process_props,
        "parent_guid": parent_guid if event_type == "PROCESS_CREATE" else None,
        "process_guid": process_guid if event_type == "PROCESS_CREATE" else None,
        "user_id": user,
        "user_event_id": event_id if user else None,
    }

    file_path = _optional_text(event, "file_path")
    if file_path:
        row["file_artifact"] = {
            "event_id": event_id,
            "artifact_id": f"file:{file_path.casefold()}",
            "path": file_path,
            "host": host,
        }

    registry_path = _optional_text(event, "registry_object")
    if registry_path:
        row["registry_artifact"] = {
            "event_id": event_id,
            "artifact_id": f"registry:{host}:{registry_path.casefold()}",
            "path": registry_path,
            "details": _optional_text(event, "registry_details"),
            "host": host,
        }

    destination_ip = _optional_text(event, "destination_ip")
    if destination_ip:
        row["ip_artifact"] = {
            "event_id": event_id,
            "artifact_id": f"ip:{destination_ip}",
            "address": destination_ip,
            "port": event.get("destination_port"),
            "host": host,
        }

    domain = _optional_text(event, "dns_query") or _optional_text(event, "destination_domain")
    if domain:
        normalized_domain = domain
        row["domain_artifact"] = {
            "event_id": event_id,
            "artifact_id": f"domain:{normalized_domain.casefold()}",
            "name": normalized_domain,
            "host": host,
            "results": _optional_text(event, "dns_results"),
        }

    return row


def load_jsonl(path: str | Path, dataset_id: str) -> list[dict[str, Any]]:
    """Load and validate an entire JSONL file before any graph writes occur."""
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"normalized event file not found: {source}")

    rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    with source.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                row = prepare_event(event, dataset_id)
            except (json.JSONDecodeError, ValueError, TypeError) as exc:
                raise ValueError(f"invalid normalized event at line {line_number}: {exc}") from exc
            event_id = row["event_props"]["id"]
            if event_id in seen_ids:
                raise ValueError(f"duplicate event_id {event_id!r} in normalized file")
            seen_ids.add(event_id)
            rows.append(row)

    if not rows:
        raise ValueError(f"normalized event file contains no events: {source}")
    return rows


def chunks(items: list[dict[str, Any]], size: int) -> Iterable[list[dict[str, Any]]]:
    if size < 1:
        raise ValueError("chunk size must be positive")
    for offset in range(0, len(items), size):
        yield items[offset : offset + size]
