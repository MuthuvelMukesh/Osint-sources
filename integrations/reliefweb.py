from __future__ import annotations

import httpx
from datetime import datetime, timezone
from typing import Any

from core.config import settings
from .base import ProviderResult


RELIEFWEB_DISASTERS_API = "https://api.reliefweb.int/v1/disasters"


async def fetch_reliefweb_events(client: httpx.AsyncClient | None = None) -> ProviderResult:
    params = {
        "appname": "osint-platform",
        "limit": "15",
        "preset": "latest",
        "profile": "full",
    }
    headers = {"User-Agent": settings.user_agent}

    try:
        if client is not None:
            response = await client.get(RELIEFWEB_DISASTERS_API, params=params, headers=headers, timeout=settings.request_timeout)
        else:
            async with httpx.AsyncClient(timeout=settings.request_timeout) as http_client:
                response = await http_client.get(RELIEFWEB_DISASTERS_API, params=params, headers=headers)

        if response.status_code != 200:
            return ProviderResult(
                provider="ReliefWeb",
                status="error",
                error=f"ReliefWeb API returned HTTP {response.status_code}",
            )

        data = response.json()
        items = data.get("data") or []

        events: list[dict[str, Any]] = []
        for entry in items:
            fields = entry.get("fields") or {}
            countries = fields.get("country") or []
            primary_country = countries[0] if countries else {}
            loc = primary_country.get("location") or {}

            date_info = fields.get("date") or {}
            created = date_info.get("created") or datetime.now(timezone.utc).isoformat()

            types = fields.get("type") or []
            primary_type = types[0].get("name", "Disaster") if types else "Disaster"

            event_id = f"event_rw_{entry.get('id', 'unknown')}"
            country_name = primary_country.get("name", "Global")

            events.append({
                "id": event_id,
                "title": fields.get("name") or "ReliefWeb Disaster Alert",
                "category": "Natural Disaster",
                "location": country_name,
                "latitude": float(loc.get("lat", 0.0)),
                "longitude": float(loc.get("lon", 0.0)),
                "timestamp": created,
                "source": "ReliefWeb",
                "url": fields.get("url") or f"https://reliefweb.int/disaster/{entry.get('id')}",
                "entities": ["ReliefWeb", country_name, primary_type],
                "confidence": "HIGH",
                "related_events": [],
                "status": fields.get("status", "alert").capitalize(),
                "description": fields.get("description", f"{primary_type} event reported in {country_name}."),
            })

        return ProviderResult(
            provider="ReliefWeb",
            status="success" if events else "no_matches",
            data={
                "events": events,
                "count": len(events),
            },
        )
    except Exception as exc:
        return ProviderResult(
            provider="ReliefWeb",
            status="error",
            error=str(exc),
        )
