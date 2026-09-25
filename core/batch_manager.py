from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from core.stream_bus import stream_bus


_jobs: dict[str, dict[str, Any]] = {}


def get_batch_job(job_id: str) -> dict[str, Any] | None:
    return _jobs.get(job_id)


def create_batch_job(jobs: list[dict[str, str]], investigation_id: str | None = None) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    job_id = f"batch_{uuid4().hex[:12]}"
    record = {
        "job_id": job_id,
        "investigation_id": investigation_id,
        "status": "pending",
        "total_jobs": len(jobs),
        "completed_count": 0,
        "created_at": now,
        "updated_at": now,
        "jobs": jobs,
        "results": [],
    }
    _jobs[job_id] = record
    return record


async def process_batch_job(job_id: str) -> None:
    record = _jobs.get(job_id)
    if not record:
        return

    record["status"] = "processing"
    record["updated_at"] = datetime.now(timezone.utc).isoformat()

    inv_id = record.get("investigation_id") or "global"

    # Lazy imports to avoid circular dependencies
    from api.osint import (
        scan_domain,
        scan_email,
        scan_ip,
        search_username,
        threat_lookup,
        url_lookup,
    )
    from api.schemas import DomainRequest, EmailRequest, IPRequest, IndicatorRequest, UsernameRequest
    from integrations.gdelt import lookup_gdelt
    from integrations.wayback import lookup_wayback

    for item in record["jobs"]:
        job_type = item.get("type", "").strip().lower()
        val = item.get("value", "").strip()
        job_res: dict[str, Any] = {"type": job_type, "value": val, "status": "pending"}

        try:
            if job_type == "domain":
                resp = await scan_domain(DomainRequest(domain=val, active=False))
                job_res["result"] = resp["data"]
                job_res["status"] = "completed"
            elif job_type == "email":
                resp = await scan_email(EmailRequest(email=val))
                job_res["result"] = resp["data"]
                job_res["status"] = "completed"
            elif job_type == "ip":
                resp = await scan_ip(IPRequest(ip=val, skip_portscan=True))
                job_res["result"] = resp["data"]
                job_res["status"] = "completed"
            elif job_type == "username":
                resp = await search_username(UsernameRequest(username=val))
                job_res["result"] = resp["data"]
                job_res["status"] = "completed"
            elif job_type == "threat":
                resp = await threat_lookup(IndicatorRequest(value=val))
                job_res["result"] = resp["data"]
                job_res["status"] = "completed"
            elif job_type == "url":
                resp = await url_lookup(IndicatorRequest(value=val))
                job_res["result"] = resp["data"]
                job_res["status"] = "completed"
            elif job_type == "wayback":
                wb = await lookup_wayback(val)
                job_res["result"] = wb.data
                job_res["status"] = "completed"
            elif job_type == "gdelt":
                gd = await lookup_gdelt(val)
                job_res["result"] = gd.data
                job_res["status"] = "completed"
            else:
                job_res["status"] = "error"
                job_res["error"] = f"Unsupported job type: {job_type}"
        except Exception as exc:
            job_res["status"] = "error"
            job_res["error"] = str(exc)

        record["results"].append(job_res)
        record["completed_count"] += 1
        record["updated_at"] = datetime.now(timezone.utc).isoformat()

        # Stream update event
        await stream_bus.broadcast(
            inv_id,
            "batch_job_progress",
            {
                "job_id": job_id,
                "completed": record["completed_count"],
                "total": record["total_jobs"],
                "latest_item": job_res,
            },
        )

    record["status"] = "completed"
    record["updated_at"] = datetime.now(timezone.utc).isoformat()
    await stream_bus.broadcast(
        inv_id,
        "batch_job_completed",
        {"job_id": job_id, "total": record["total_jobs"]},
    )
