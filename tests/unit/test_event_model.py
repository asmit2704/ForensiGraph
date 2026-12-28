import json
import tempfile
import unittest
from pathlib import Path

from graph.event_model import dataset_fingerprint, load_jsonl, normalize_timestamp, prepare_event


BASE = {
    "event_id": "sysmon-100",
    "timestamp": "2026-10-07T06:05:42.326351Z",
    "event_type": "REGISTRY_CREATE",
    "host": "ENDPOINT-01",
    "source": "Sysmon",
    "source_event_record_id": 100,
    "event_id_source": 12,
    "process_guid": "{process-guid-1}",
    "process_name": "powershell.exe",
    "process_id": 1234,
    "user": "DOMAIN\\analyst",
    "registry_object": "HKLM\\Software\\Example",
    "raw_fields": {"EventType": "CreateKey", "TargetObject": "HKLM\\Software\\Example"},
}


class EventModelTests(unittest.TestCase):
    def test_timestamp_normalizes_to_utc(self):
        self.assertEqual(normalize_timestamp("2026-10-07T08:05:42+02:00"), "2026-10-07T06:05:42.000000Z")

    def test_timezone_is_required(self):
        with self.assertRaises(ValueError):
            normalize_timestamp("2026-10-07T06:05:42")

    def test_registry_event_keeps_event_even_without_process_guid(self):
        event = dict(BASE, process_guid=None, registry_object="HKLM\\Software\\Example")
        row = prepare_event(event, "abc123")
        self.assertIsNone(row["process_props"])
        self.assertEqual(row["event_props"]["id"], "sysmon-100")
        self.assertEqual(row["registry_artifact"]["path"], "HKLM\\Software\\Example")

    def test_file_network_and_dns_artifacts(self):
        event = dict(BASE, event_type="NETWORK_CONNECT", file_path="C:\\temp\\a.txt", destination_ip="192.0.2.1", destination_port=443, dns_query="example.test.")
        row = prepare_event(event, "abc123")
        self.assertEqual(row["file_artifact"]["path"], "C:\\temp\\a.txt")
        self.assertEqual(row["ip_artifact"]["address"], "192.0.2.1")
        self.assertEqual(row["domain_artifact"]["name"], "example.test.")

    def test_missing_required_field_is_rejected(self):
        event = dict(BASE)
        del event["host"]
        with self.assertRaisesRegex(ValueError, "host"):
            prepare_event(event, "abc123")

    def test_fingerprint_is_stable_for_exact_file_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_text(json.dumps(BASE) + "\n", encoding="utf-8")
            first = dataset_fingerprint(path)
            self.assertEqual(first, dataset_fingerprint(path))
            path.write_text(json.dumps(dict(BASE, event_id="sysmon-101")) + "\n", encoding="utf-8")
            self.assertNotEqual(first, dataset_fingerprint(path))

    def test_jsonl_loader_rejects_duplicate_event_ids_before_ingestion(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_text(json.dumps(BASE) + "\n" + json.dumps(BASE) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate event_id"):
                load_jsonl(path, "abc123")

    def test_jsonl_loader_reports_bad_line_number(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_text(json.dumps(BASE) + "\n{" + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "line 2"):
                load_jsonl(path, "abc123")


if __name__ == "__main__":
    unittest.main()
