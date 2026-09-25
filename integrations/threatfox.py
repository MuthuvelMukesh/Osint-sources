from __future__ import annotations

import httpx
from typing import Any

from core.config import settings
from .base import ProviderResult


THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"


async def lookup_threatfox(indicator: str, client: httpx.AsyncClient | None = None) -> ProviderResult:
    target = indicator.strip()
    payload_body = {
        "query": "search_ioc",
        "search_term": target,
    }
    headers = {"User-Agent": settings.user_agent}

    try:
        if client is not None:
            response = await client.post(THREATFOX_API, json=payload_body, headers=headers, timeout=settings.request_timeout)
        else:
            async with httpx.AsyncClient(timeout=settings.request_timeout) as http_client:
                response = await http_client.post(THREATFOX_API, json=payload_body, headers=headers)

        if response.status_code != 200:
            return ProviderResult(
                provider="ThreatFox",
                status="error",
                error=f"ThreatFox HTTP {response.status_code}",
            )

        payload: dict[str, Any] = response.json()
        query_status = payload.get("query_status", "no_result")

        if query_status == "ok":
            items = payload.get("data") or []
            matches = [
                {
                    "id": item.get("id"),
                    "ioc": item.get("ioc"),
                    "threat_type": item.get("threat_type"),
                    "threat_type_desc": item.get("threat_type_desc"),
                    "ioc_type": item.get("ioc_type"),
                    "confidence_level": item.get("confidence_level"),
                    "first_seen": item.get("first_seen"),
                    "tags": item.get("tags") or [],
                    "reporter": item.get("reporter"),
                }
                for item in items
            ]
            return ProviderResult(
                provider="ThreatFox",
                status="success",
                data={
                    "query_status": "ok",
                    "matches": matches,
                    "match_count": len(matches),
                    "raw": payload,
                },
            )
        else:
            return ProviderResult(
                provider="ThreatFox",
                status="no_matches",
                data={"query_status": query_status, "matches": [], "match_count": 0},
            )

    except Exception as exc:
        return ProviderResult(
            provider="ThreatFox",
            status="error",
            error=str(exc),
        )
