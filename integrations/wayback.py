from __future__ import annotations

import httpx
from typing import Any

from core.config import settings
from .base import ProviderResult


WAYBACK_AVAILABILITY_API = "http://archive.org/wayback/available"
WAYBACK_CDX_API = "https://web.archive.org/cdx/search/cdx"


async def lookup_wayback(url_or_domain: str, client: httpx.AsyncClient | None = None) -> ProviderResult:
    target = url_or_domain.strip()
    headers = {"User-Agent": settings.user_agent}

    try:
        if client is not None:
            avail_resp = await client.get(
                WAYBACK_AVAILABILITY_API,
                params={"url": target},
                headers=headers,
                timeout=settings.request_timeout,
            )
        else:
            async with httpx.AsyncClient(timeout=settings.request_timeout) as http_client:
                avail_resp = await http_client.get(
                    WAYBACK_AVAILABILITY_API,
                    params={"url": target},
                    headers=headers,
                )

        if avail_resp.status_code != 200:
            return ProviderResult(
                provider="Wayback Machine",
                status="error",
                error=f"Wayback availability API returned HTTP {avail_resp.status_code}",
            )

        avail_data = avail_resp.json()
        snapshots = avail_data.get("archived_snapshots", {})
        closest = snapshots.get("closest")

        is_available = bool(closest and closest.get("available"))
        snapshot_url = closest.get("url") if closest else None
        snapshot_timestamp = closest.get("timestamp") if closest else None

        # Fetch optional CDX timeline captures (best effort)
        captures: list[dict[str, Any]] = []
        try:
            cdx_params = {
                "url": target,
                "output": "json",
                "limit": "10",
                "fl": "timestamp,original,mimetype,statuscode",
            }
            if client is not None:
                cdx_resp = await client.get(
                    WAYBACK_CDX_API,
                    params=cdx_params,
                    headers=headers,
                    timeout=min(settings.request_timeout, 5.0),
                )
            else:
                async with httpx.AsyncClient(timeout=min(settings.request_timeout, 5.0)) as http_client:
                    cdx_resp = await http_client.get(
                        WAYBACK_CDX_API,
                        params=cdx_params,
                        headers=headers,
                    )
            if cdx_resp.status_code == 200:
                cdx_json = cdx_resp.json()
                if isinstance(cdx_json, list) and len(cdx_json) > 1:
                    headers_row = cdx_json[0]
                    for row in cdx_json[1:]:
                        captures.append(dict(zip(headers_row, row)))
        except Exception:
            # CDX is optional enrichment; do not fail overall lookup if CDX fails
            pass

        return ProviderResult(
            provider="Wayback Machine",
            status="success" if is_available or captures else "no_matches",
            data={
                "target": target,
                "available": is_available,
                "closest_snapshot": {
                    "url": snapshot_url,
                    "timestamp": snapshot_timestamp,
                } if closest else None,
                "timeline_captures": captures,
                "capture_count": len(captures),
            },
        )
    except Exception as exc:
        return ProviderResult(
            provider="Wayback Machine",
            status="error",
            error=str(exc),
        )
