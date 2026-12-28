import unittest
from datetime import datetime, timezone, date, time, timedelta

from graph.serialization import to_json_safe


class FakeNeo4jDateTime:
    def __init__(self, value):
        self.value = value

    def to_native(self):
        return self.value


class SerializationTests(unittest.TestCase):
    def test_neo4j_datetime_becomes_iso_string(self):
        value = FakeNeo4jDateTime(datetime(2026, 11, 2, 10, 0, tzinfo=timezone.utc))
        self.assertEqual(to_json_safe(value), "2026-11-02T10:00:00+00:00")

    def test_nested_neo4j_values_are_normalized(self):
        value = {
            "event": {"timestamp": FakeNeo4jDateTime(datetime(2026, 1, 2, tzinfo=timezone.utc))},
            "artifacts": [{"created": date(2026, 1, 2), "at": time(12, 30)}],
            "duration": timedelta(seconds=2),
        }
        result = to_json_safe(value)
        self.assertEqual(result["event"]["timestamp"], "2026-01-02T00:00:00+00:00")
        self.assertEqual(result["artifacts"][0]["created"], "2026-01-02")
        self.assertEqual(result["artifacts"][0]["at"], "12:30:00")
        self.assertEqual(result["duration"], 2.0)

    def test_json_primitives_are_preserved(self):
        value = {"id": "evt-1", "count": 2, "score": 0.5, "valid": True, "missing": None}
        self.assertEqual(to_json_safe(value), value)


if __name__ == "__main__":
    unittest.main()
