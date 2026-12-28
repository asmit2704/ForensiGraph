"""Convert Neo4j values into JSON-safe Python primitives."""
from __future__ import annotations

from datetime import date, datetime, time, timedelta
from typing import Any


def to_json_safe(value: Any) -> Any:
    """Recursively normalize Neo4j temporal and container values.

    Neo4j temporal values expose ``to_native()``. Native Python date/time
    values are then represented using ISO 8601 strings, which FastAPI and
    Pydantic can serialize consistently.
    """
    if value is None or isinstance(value, (str, int, float, bool)):
        return value

    if isinstance(value, (datetime, date, time)):
        return value.isoformat()

    if isinstance(value, timedelta):
        return value.total_seconds()

    if isinstance(value, dict):
        return {str(key): to_json_safe(item) for key, item in value.items()}

    if isinstance(value, (list, tuple, set)):
        return [to_json_safe(item) for item in value]

    # neo4j.time.DateTime / Date / Time / Duration provide to_native().
    to_native = getattr(value, "to_native", None)
    if callable(to_native):
        try:
            native_value = to_native()
        except Exception:
            native_value = value
        if native_value is not value:
            return to_json_safe(native_value)

    # Fallback for Neo4j temporal wrappers that expose iso_format().
    iso_format = getattr(value, "iso_format", None)
    if callable(iso_format):
        try:
            return str(iso_format())
        except Exception:
            pass

    # Avoid leaking a non-serializable driver-specific object to FastAPI.
    return str(value)
