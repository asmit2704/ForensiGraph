from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class CanonicalEvent(BaseModel):

    event_id: str

    source_event_record_id: Optional[int] = None

    timestamp: datetime

    event_type: str

    host: str

    user: Optional[str] = None

    process_guid: Optional[str] = None

    parent_process_guid: Optional[str] = None

    process_name: Optional[str] = None

    process_id: Optional[int] = None

    parent_process: Optional[str] = None

    parent_pid: Optional[int] = None

    command_line: Optional[str] = None

    parent_command_line: Optional[str] = None

    image_path: Optional[str] = None

    hash: Optional[str] = None

    source: str

    event_id_source: int

    destination_ip: Optional[str] = None

    destination_port: Optional[int] = None

    destination_domain: Optional[str] = None

    source_ip: Optional[str] = None

    source_port: Optional[int] = None

    file_path: Optional[str] = None

    registry_object: Optional[str] = None

    registry_details: Optional[str] = None

    dns_query: Optional[str] = None

    dns_results: Optional[str] = None

    mitre_technique: Optional[str] = None

    raw_fields: dict = Field(default_factory=dict)