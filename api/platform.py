from __future__ import annotations

from fastapi import APIRouter, HTTPException

from correlation import correlation_engine, entity_resolver
from database import repositories
from integrations.registry import list_sources, set_source_enabled, source_health
from intelligence.event_engine import list_event_feed
from intelligence.summarizer import evidence_grounded_summary
from intelligence.timeline import build_timeline
from reports.csv import render_csv
from reports.html import render_html
from reports.json import render_json

from .common import envelope
from .schemas import IndicatorRequest, InvestigationRequest, ReportRequest, SourceToggleRequest


router = APIRouter(prefix="/api/v1", tags=["platform"])


@router.get("/health")
async def health() -> dict:
    return {
        "status": "healthy",
        "version": "2.0.0",
        "database": "sqlite",
        "api_keys_required": False,
        "active_recon_default": False,
    }


@router.get("/sources")
async def sources(category: str | None = None) -> dict:
    return envelope(list_sources(category))


@router.patch("/sources/{name}")
async def toggle_source(name: str, request: SourceToggleRequest) -> dict:
    try:
        return envelope(set_source_enabled(name, request.enabled))
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Unknown source") from exc


@router.get("/source-health")
async def health_sources() -> dict:
    return envelope(source_health())


@router.get("/entities")
async def entities() -> dict:
    return envelope(repositories.list_entities())


@router.post("/entities")
async def create_entity(request: IndicatorRequest) -> dict:
    entity = entity_resolver.resolve_entity(request.value, ["manual"], "LOW")
    return envelope(entity)


@router.get("/graph")
async def graph() -> dict:
    entities = repositories.list_entities()
    relationships = repositories.list_relationships()
    return envelope({"nodes": entities, "edges": relationships})


@router.get("/evidence")
async def evidence() -> dict:
    return envelope(repositories.list_evidence())


@router.get("/events")
async def events() -> dict:
    return envelope(list_event_feed())


@router.get("/news")
async def news() -> dict:
    return envelope(
        {
            "events": list_event_feed(),
            "note": "News/event normalization is source-backed; configured feeds do not fabricate live claims when offline.",
        }
    )


@router.get("/events/correlated")
async def correlated_events() -> dict:
    return envelope(correlation_engine.correlate_events(list_event_feed()))


@router.get("/timeline")
async def timeline() -> dict:
    return envelope(build_timeline())


@router.get("/investigations")
async def investigations() -> dict:
    return envelope(repositories.list_investigations())


@router.post("/investigations")
async def create_investigation(request: InvestigationRequest) -> dict:
    return envelope(repositories.create_investigation(request.title, request.target))


@router.post("/reports")
async def generate_report(request: ReportRequest) -> dict:
    payload = evidence_grounded_summary(
        repositories.list_evidence(),
        repositories.list_entities(),
        repositories.list_relationships(),
    )
    fmt = request.format.lower()
    if fmt == "html":
        content = render_html(payload)
    elif fmt == "csv":
        content = render_csv([payload])
    elif fmt in {"json", "markdown", "md"}:
        content = render_json(payload)
    else:
        raise HTTPException(status_code=422, detail="Supported formats: json, html, csv, markdown")
    return envelope({"format": fmt, "content": content, "summary": payload})
