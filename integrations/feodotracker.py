from __future__ import annotations

import httpx
import time
from typing import Any

from core.config import settings
from .base import ProviderResult


FEODO_BLOCKLIST_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
CACHE_TTL_SECONDS = 3600  # 1 hour cache TTL

_cached_blocklist: list[dict[str, Any]] = []
_cache_timestamp: float = 0.0


def clear_feodo_cache() -> None:
    global _cached_blocklist, _cache_timestamp
    _cached_blocklist = []
    _cache_timestamp = 0.0


async def _get_feodo_blocklist(client: httpx.AsyncClient | None = None, force_refresh: bool = False) -> list[dict[str, Any]]:
    global _cached_blocklist, _cache_timestamp
    now = time.time()
    if client is None and not force_refresh and _cached_blocklist and (now - _cache_timestamp) < CACHE_TTL_SECONDS:
        return _cached_blocklist

    headers = {"User-Agent": settings.user_agent}
    try:
        if client is not None:
            response = await client.get(FEODO_BLOCKLIST_URL, headers=headers, timeout=settings.request_timeout)
        else:
            async with httpx.AsyncClient(timeout=settings.request_timeout) as http_client:
                response = await http_client.get(FEODO_BLOCKLIST_URL, headers=headers)

        if response.status_code == 200:
            data = response.json()
            if isinstance(data, list):
                _cached_blocklist = data
                _cache_timestamp = now
                return _cached_blocklist
    except Exception:
        # If refresh fails but we have stale cache, return stale cache
        if _cached_blocklist:
            return _cached_blocklist
        raise

    return _cached_blocklist


async def lookup_feodotracker(indicator: str, client: httpx.AsyncClient | None = None) -> ProviderResult:
    target = indicator.strip()
    # Strip protocol/port/path if present
    if "://" in target:
        target = target.split("://", 1)[1].split("/")[0].split(":")[0]
    elif ":" in target and not target.count(":") > 1:  # not ipv6
        target = target.split(":")[0]

    try:
        blocklist = await _get_feodo_blocklist(client)
        matches = [
            item for item in blocklist
            if item.get("ip_address") == target or item.get("hostname") == target
        ]

        if matches:
            return ProviderResult(
                provider="Feodo Tracker",
                status="success",
                data={
                    "query_status": "ok",
                    "matches": matches,
                    "match_count": len(matches),
                },
            )
        else:
            return ProviderResult(
                provider="Feodo Tracker",
                status="no_matches",
                data={"query_status": "no_match", "matches": [], "match_count": 0},
            )
    except Exception as exc:
        return ProviderResult(
            provider="Feodo Tracker",
            status="error",
            error=str(exc),
        )
