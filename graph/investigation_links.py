"""Classify event-to-entity links for clear investigation API responses."""
from __future__ import annotations

from typing import Any

ARTIFACT_RELATIONSHIPS = {
    "OBSERVED_FILE",
    "OBSERVED_REGISTRY",
    "OBSERVED_CONNECTION",
    "OBSERVED_DNS_QUERY",
}


def split_event_links(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Separate forensic artifacts from user attribution relationships.

    ASSOCIATED_WITH_USER is useful process context, but a User node is not a
    forensic artifact. Keep it in its own response collection.
    """
    artifacts: list[dict[str, Any]] = []
    associated_users: list[dict[str, Any]] = []
    for row in rows:
        event_id = row.get("event_id")
        for link in row.get("links", []):
            if not link:
                continue
            relationship = link.get("relationship")
            item = {"event_id": event_id, **link}
            if relationship in ARTIFACT_RELATIONSHIPS:
                artifacts.append(item)
            elif relationship == "ASSOCIATED_WITH_USER":
                associated_users.append({
                    "event_id": event_id,
                    "user": {
                        "labels": link.get("labels", []),
                        "properties": link.get("properties", {}),
                    },
                })
    return artifacts, associated_users
