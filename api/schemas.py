from typing import Any
from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: str
    service: str


class ReadinessResponse(BaseModel):
    ready: bool
    missing_files: list[str] = Field(default_factory=list)
    services: dict[str, bool] = Field(default_factory=dict)
    errors: dict[str, str] = Field(default_factory=dict)


class TimelineResponse(BaseModel):
    process_guid: str
    count: int
    events: list[dict[str, Any]]


class InvestigationResponse(BaseModel):
    finding: str
    dataset_id: str
    process: dict[str, Any]
    event_count_returned: int
    event_type_counts: dict[str, int]
    timeline: list[dict[str, Any]]
    artifacts: list[dict[str, Any]]
    associated_users: list[dict[str, Any]] = Field(default_factory=list)
    limitations: list[str]
