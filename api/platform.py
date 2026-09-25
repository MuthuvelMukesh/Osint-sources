import asyncio
import hashlib
import json
from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from fastapi.responses import StreamingResponse

from core.batch_manager import create_batch_job, get_batch_job, process_batch_job
from core.stream_bus import stream_bus
from correlation import correlation_engine, entity_resolver
from correlation.confidence import propagate_confidence
from correlation.contradiction_detector import detect_contradictions_in_evidence
from database import repositories
from integrations.gdelt import lookup_gdelt
from integrations.registry import list_sources, set_source_enabled, source_health
from integrations.wayback import lookup_wayback
from intelligence.event_engine import list_event_feed, refresh_live_events
from intelligence.summarizer import (
    OllamaNotConfigured,
    OllamaServiceUnavailable,
    evidence_grounded_summary,
    generate_grounded_summary,
)
from intelligence.timeline import build_timeline
from reports.csv import render_csv
from reports.html import render_html
from reports.json import render_json

from .common import envelope
from .schemas import (
    BatchRequest,
    IndicatorRequest,
    InvestigationRequest,
    KeyCreateRequest,
    ReportRequest,
    SourceToggleRequest,
)


router = APIRouter(prefix="/api/v1", tags=["platform"])


@router.post("/keys")
async def create_key(request: Request, body: KeyCreateRequest = KeyCreateRequest()) -> dict:
    has_keys = repositories.has_api_keys()
    if has_keys:
        api_key = request.headers.get("x-api-key")
        if not api_key or not repositories.verify_api_key(api_key):
            raise HTTPException(
                status_code=403,
                detail="Instance already initialized. Valid X-API-Key required to generate additional keys.",
            )
    raw_key, record = repositories.create_api_key(label=body.label)
    return envelope({
        "key": raw_key,
        "id": record["id"],
        "label": record["label"],
        "created_at": record["created_at"],
        "note": "Save this API key; it will not be displayed again.",
    })


@router.get("/keys")
async def list_keys() -> dict:
    return envelope(repositories.list_api_keys())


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


@router.get("/relationships/{id}/explain")
async def explain_relationship(id: str) -> dict:
    rel = repositories.get_relationship(id)
    if not rel:
        raise HTTPException(status_code=404, detail="Relationship not found")

    evidence_ids = rel.get("evidence", [])
    evidence_records = repositories.get_evidence_by_ids(evidence_ids)

    # Detect contradictions among contributing evidence
    contradictions = detect_contradictions_in_evidence(evidence_records)

    evidence_confidences = [ev.get("confidence", "LOW") for ev in evidence_records]
    if contradictions:
        computed_confidence = "CONFLICTING"
        reason = f"CONFLICTING: Contradictions detected across evidence ({len(contradictions)} conflicting attributes)"
    elif evidence_confidences:
        computed_confidence = propagate_confidence(evidence_confidences)
        unique_sources = list({ev.get("source") for ev in evidence_records if ev.get("source")})
        num_sources = len(unique_sources)
        if num_sources >= 3:
            reason = f"HIGH: {num_sources} independent sources ({', '.join(unique_sources)}) corroborate this relationship, no conflicts detected"
        elif num_sources == 2:
            reason = f"MEDIUM: 2 independent sources ({', '.join(unique_sources)}) corroborate this relationship, no conflicts detected"
        else:
            reason = f"{computed_confidence}: 1 source ({unique_sources[0] if unique_sources else 'Unknown'}) observed this relationship without secondary corroboration"
    else:
        computed_confidence = rel.get("confidence", "UNVERIFIED")
        reason = f"{computed_confidence}: No direct evidence records found linked to relationship"

    chain = [
        {
            "evidence_id": ev["id"],
            "source": ev.get("source"),
            "collector": ev.get("collector"),
            "observed_at": ev.get("observed_at"),
            "confidence": ev.get("confidence"),
            "summary_snippet": str(ev.get("normalized_result", {}).get("result", {}))[:300],
            "raw_result": ev.get("raw_result"),
        }
        for ev in evidence_records
    ]

    payload = {
        "relationship_id": rel["id"],
        "source": rel["source"],
        "target": rel["target"],
        "relationship": rel["relationship"],
        "stored_confidence": rel.get("confidence"),
        "computed_confidence": computed_confidence,
        "reason": reason,
        "evidence_count": len(evidence_records),
        "evidence_chain": chain,
        "contradictions": contradictions,
    }
    return envelope(payload)


@router.get("/evidence")
async def evidence() -> dict:
    return envelope(repositories.list_evidence())


@router.get("/events")
async def events(refresh: bool = False) -> dict:
    if refresh:
        await refresh_live_events()
    return envelope(list_event_feed())


@router.post("/events/refresh")
async def refresh_events() -> dict:
    new_events = await refresh_live_events()
    return envelope({"refreshed": len(new_events), "events": list_event_feed()})


@router.post("/wayback")
async def wayback_lookup(request: IndicatorRequest) -> dict:
    result = await lookup_wayback(request.value)
    evidence = repositories.add_evidence(
        source="Wayback Machine",
        collector="wayback_collector",
        raw_result=result.data,
        normalized_result={"target": request.value, "type": "archive", "result": result.data},
        confidence="HIGH" if result.status == "success" else "UNVERIFIED",
    )
    return envelope(result.data, [evidence])


@router.post("/gdelt")
async def gdelt_lookup(request: IndicatorRequest) -> dict:
    result = await lookup_gdelt(request.value)
    evidence = repositories.add_evidence(
        source="GDELT",
        collector="gdelt_collector",
        raw_result=result.data,
        normalized_result={"query": request.value, "type": "news", "result": result.data},
        confidence="MEDIUM" if result.status == "success" else "UNVERIFIED",
    )
    return envelope(result.data, [evidence])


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


@router.get("/investigations/{id}")
async def get_investigation_detail(id: str) -> dict:
    inv = repositories.get_investigation(id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return envelope(inv)


@router.post("/investigations/{id}/entities")
async def add_investigation_entity(id: str, request: IndicatorRequest) -> dict:
    inv = repositories.get_investigation(id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    entity = entity_resolver.resolve_entity(request.value, ["investigation_link"], "MEDIUM")
    link = repositories.link_entity_to_investigation(id, entity["id"])
    return envelope({"link": link, "entity": entity})


@router.post("/investigations/{id}/evidence")
async def add_investigation_evidence(id: str, body: dict) -> dict:
    inv = repositories.get_investigation(id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    evidence_id = body.get("evidence_id")
    if not evidence_id:
        raise HTTPException(status_code=422, detail="Missing evidence_id in request body")
    link = repositories.link_evidence_to_investigation(id, evidence_id)
    return envelope(link)


@router.get("/investigations/{id}/export")
async def export_investigation(id: str) -> dict:
    inv = repositories.get_investigation(id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    evidence_records = repositories.get_investigation_evidence(id)
    entity_records = repositories.get_investigation_entities(id)
    exported_at = repositories.utc_now()

    bundle_content = {
        "investigation_id": inv["id"],
        "title": inv["title"],
        "target": inv["target"],
        "status": inv["status"],
        "created_at": inv["created_at"],
        "exported_at": exported_at,
        "evidence_count": len(evidence_records),
        "entity_count": len(entity_records),
        "evidence": evidence_records,
        "entities": entity_records,
    }

    # Canonical JSON string for deterministic SHA-256 integrity manifest
    canonical_repr = json.dumps(bundle_content, sort_keys=True, default=str)
    manifest_hash = hashlib.sha256(canonical_repr.encode("utf-8")).hexdigest()

    export_bundle = {
        "manifest_version": "1.0",
        "manifest_hash": manifest_hash,
        "hash_algorithm": "SHA-256",
        "integrity_notice": (
            "Chain-of-custody verification artifact. The manifest SHA-256 hash guarantees "
            "tamper-evidence and bit-level integrity of this evidence bundle from export time. "
            "This proves integrity, not third-party cryptographic authorship."
        ),
        "bundle": bundle_content,
    }
    return envelope(export_bundle)


@router.get("/investigations/{id}/diff")
async def diff_investigation(id: str, since: str) -> dict:
    inv = repositories.get_investigation(id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    diff_data = repositories.get_investigation_diff(id, since)
    return envelope(diff_data)


@router.post("/investigations/{id}/summarize")
async def summarize_investigation(id: str) -> dict:
    inv = repositories.get_investigation(id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    evidence_records = repositories.get_investigation_evidence(id)
    if not evidence_records:
        evidence_records = repositories.list_evidence()

    try:
        summary_result = await generate_grounded_summary(inv, evidence_records)
        return envelope(summary_result)
    except (OllamaNotConfigured, OllamaServiceUnavailable) as exc:
        raise HTTPException(status_code=501, detail=str(exc))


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


@router.post("/batch")
async def start_batch(request: BatchRequest, background_tasks: BackgroundTasks, investigation_id: str | None = None) -> dict:
    job_dicts = [{"type": item.type, "value": item.value} for item in request.jobs]
    job_record = create_batch_job(job_dicts, investigation_id=investigation_id)
    background_tasks.add_task(process_batch_job, job_record["job_id"])
    return envelope({
        "job_id": job_record["job_id"],
        "status": "pending",
        "total_jobs": job_record["total_jobs"],
        "message": "Batch processing initiated asynchronously. Poll GET /api/v1/batch/{job_id} for progress.",
    })


@router.get("/batch/{job_id}")
async def get_batch_status(job_id: str) -> dict:
    job = get_batch_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Batch job not found")
    return envelope(job)


@router.get("/investigations/{id}/stream")
async def stream_investigation(id: str, limit: int | None = None):
    async def event_generator():
        q = stream_bus.subscribe(id)
        events_sent = 0
        try:
            connected_data = json.dumps({"status": "connected", "investigation_id": id})
            yield f"event: connect\ndata: {connected_data}\n\n"
            events_sent += 1
            if limit is not None and events_sent >= limit:
                return

            while True:
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=15.0)
                    evt_name = msg.get("event", "update")
                    data_str = json.dumps(msg.get("data", {}))
                    yield f"event: {evt_name}\ndata: {data_str}\n\n"
                    events_sent += 1
                    if limit is not None and events_sent >= limit:
                        return
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            stream_bus.unsubscribe(id, q)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )

