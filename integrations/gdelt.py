from __future__ import annotations

import httpx
from typing import Any

from core.config import settings
from .base import ProviderResult


GDELT_DOC_API = "https://api.gdeltproject.org/api/v2/doc/doc"


async def lookup_gdelt(query: str, max_records: int = 10, client: httpx.AsyncClient | None = None) -> ProviderResult:
    target = query.strip()
    params = {
        "query": target,
        "mode": "artlist",
        "maxrecords": str(max(1, min(max_records, 50))),
        "format": "json",
    }
    headers = {"User-Agent": settings.user_agent}

    try:
        if client is not None:
            response = await client.get(GDELT_DOC_API, params=params, headers=headers, timeout=settings.request_timeout)
        else:
            async with httpx.AsyncClient(timeout=settings.request_timeout) as http_client:
                response = await http_client.get(GDELT_DOC_API, params=params, headers=headers)

        if response.status_code != 200:
            return ProviderResult(
                provider="GDELT",
                status="error",
                error=f"GDELT API returned HTTP {response.status_code}",
            )

        data = response.json()
        raw_articles = data.get("articles") or []
        articles: list[dict[str, Any]] = [
            {
                "url": art.get("url"),
                "title": art.get("title"),
                "seen_date": art.get("seendate"),
                "domain": art.get("domain"),
                "language": art.get("language"),
                "source_country": art.get("sourcecountry"),
            }
            for art in raw_articles
        ]

        return ProviderResult(
            provider="GDELT",
            status="success" if articles else "no_matches",
            data={
                "query": target,
                "articles": articles,
                "count": len(articles),
            },
        )
    except Exception as exc:
        return ProviderResult(
            provider="GDELT",
            status="error",
            error=str(exc),
        )
