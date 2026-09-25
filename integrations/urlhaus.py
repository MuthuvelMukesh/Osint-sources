from __future__ import annotations

import httpx
from typing import Any

from core.config import settings
from .base import ProviderResult


URLHAUS_HOST_API = "https://urlhaus-api.abuse.ch/v1/host/"
URLHAUS_URL_API = "https://urlhaus-api.abuse.ch/v1/url/"


async def lookup_urlhaus(indicator: str, client: httpx.AsyncClient | None = None) -> ProviderResult:
    target = indicator.strip()
    is_url = target.startswith(("http://", "https://"))
    api_url = URLHAUS_URL_API if is_url else URLHAUS_HOST_API
    form_data = {"url": target} if is_url else {"host": target}

    headers = {"User-Agent": settings.user_agent}

    try:
        if client is not None:
            response = await client.post(api_url, data=form_data, headers=headers, timeout=settings.request_timeout)
        else:
            async with httpx.AsyncClient(timeout=settings.request_timeout) as http_client:
                response = await http_client.post(api_url, data=form_data, headers=headers)

        if response.status_code != 200:
            return ProviderResult(
                provider="URLhaus",
                status="error",
                error=f"URLhaus HTTP {response.status_code}",
            )

        payload: dict[str, Any] = response.json()
        query_status = payload.get("query_status", "no_results")

        if query_status == "ok":
            urls = payload.get("urls") or []
            matches = [
                {
                    "url": u.get("url"),
                    "url_status": u.get("url_status"),
                    "threat": u.get("threat"),
                    "tags": u.get("tags") or [],
                    "first_seen": u.get("dateadded"),
                    "reporter": u.get("reporter"),
                }
                for u in urls
            ]
            return ProviderResult(
                provider="URLhaus",
                status="success",
                data={
                    "query_status": "ok",
                    "matches": matches,
                    "match_count": len(matches),
                    "raw": payload,
                },
            )
        elif query_status in ("no_results", "not_found"):
            return ProviderResult(
                provider="URLhaus",
                status="no_matches",
                data={"query_status": query_status, "matches": [], "match_count": 0},
            )
        else:
            return ProviderResult(
                provider="URLhaus",
                status="no_matches",
                data={"query_status": query_status, "matches": [], "match_count": 0},
            )

    except Exception as exc:
        return ProviderResult(
            provider="URLhaus",
            status="error",
            error=str(exc),
        )
