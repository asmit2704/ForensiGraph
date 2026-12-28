"""Small FastAPI surface for the ForensiGraph MVP.

No LLM, FAISS, or frontend dependency is required by these endpoints.
"""
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query

from api.schemas import HealthResponse, InvestigationResponse, ReadinessResponse, TimelineResponse
from graph.investigation import (
    EVENTS_FILE,
    InvestigationNotFoundError,
    get_event,
    get_process,
    list_processes,
    get_timeline,
    graph_stats,
    investigate_process,
)
from graph.neo4j_client import Neo4jClient

app = FastAPI(
    title="ForensiGraph API",
    version="1.0.0",
    description="Evidence-grounded Windows endpoint investigation API. Results describe observed Sysmon telemetry; they are not automatic maliciousness verdicts.",
)


@app.get("/health", response_model=HealthResponse, tags=["system"])
def health() -> HealthResponse:
    return HealthResponse(status="ok", service="forensigraph-api")


@app.get("/ready", response_model=ReadinessResponse, tags=["system"])
def ready() -> ReadinessResponse:
    missing_files: list[str] = []
    errors: dict[str, str] = {}
    services = {"neo4j": False}
    if not EVENTS_FILE.is_file():
        missing_files.append(str(EVENTS_FILE))
    try:
        client = Neo4jClient()
        try:
            services["neo4j"] = client.verify_connection()
        finally:
            client.close()
    except Exception as exc:  # readiness must report dependency failures
        errors["neo4j"] = str(exc)
    is_ready = not missing_files and services["neo4j"] and not errors
    return ReadinessResponse(ready=is_ready, missing_files=missing_files, services=services, errors=errors)


@app.get("/graph/stats", tags=["graph"])
def stats() -> dict[str, Any]:
    try:
        return graph_stats()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Unable to read active graph statistics: {exc}") from exc


@app.get("/processes", tags=["investigation"])
def processes(
    limit: int = Query(default=50, ge=1, le=500),
    name: str | None = Query(default=None, max_length=128),
) -> list[dict[str, Any]]:
    try:
        return list_processes(limit=limit, name=name)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Process listing failed: {exc}") from exc


@app.get("/processes/{process_guid}", tags=["investigation"])
def process_detail(process_guid: str) -> dict[str, Any]:
    try:
        return get_process(process_guid)
    except InvestigationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Process lookup failed: {exc}") from exc


@app.get("/processes/{process_guid}/timeline", response_model=TimelineResponse, tags=["investigation"])
def process_timeline(
    process_guid: str,
    limit: int = Query(default=200, ge=1, le=1000),
) -> TimelineResponse:
    try:
        events = get_timeline(process_guid, limit=limit)
        if not events:
            raise InvestigationNotFoundError(f"no active-dataset events found for process: {process_guid}")
        return TimelineResponse(process_guid=process_guid, count=len(events), events=events)
    except InvestigationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Timeline query failed: {exc}") from exc


@app.get("/events/{event_id}", tags=["evidence"])
def event_detail(event_id: str) -> dict[str, Any]:
    try:
        return get_event(event_id)
    except InvestigationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Event lookup failed: {exc}") from exc


@app.get("/investigations/process/{process_guid}", response_model=InvestigationResponse, tags=["investigation"])
def process_investigation(
    process_guid: str,
    limit: int = Query(default=200, ge=1, le=1000),
) -> InvestigationResponse:
    try:
        return InvestigationResponse(**investigate_process(process_guid, limit=limit))
    except InvestigationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Investigation failed: {exc}") from exc
