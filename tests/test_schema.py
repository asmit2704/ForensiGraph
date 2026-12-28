from datetime import datetime, timezone

from normalization.schemas import CanonicalEvent


event = CanonicalEvent(
    event_id="evt-00001",
    timestamp=datetime.now(timezone.utc),
    event_type="PROCESS_CREATE",
    host="WIN-CLIENT01",
    user="ASMIT\\user",
    process_name="powershell.exe",
    process_id=4212,
    parent_process="explorer.exe",
    parent_pid=1820,
    command_line="powershell.exe -Command whoami",
    image_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    source="Sysmon",
    event_id_source=1,
    mitre_technique="T1059.001"
)

print(event.model_dump_json(indent=2))