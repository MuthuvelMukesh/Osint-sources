from __future__ import annotations

import httpx
from datetime import datetime, timezone
from typing import Any

from core.config import settings
from .base import ProviderResult


USGS_FEED_URL = "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/all_day.geojson"


async def fetch_usgs_events(client: httpx.AsyncClient | None = None) -> ProviderResult:
    headers = {"User-Agent": settings.user_agent}

    try:
        if client is not None:
            response = await client.get(USGS_FEED_URL, headers=headers, timeout=settings.request_timeout)
        else:
            async with httpx.AsyncClient(timeout=settings.request_timeout) as http_client:
                response = await http_client.get(USGS_FEED_URL, headers=headers)

        if response.status_code != 200:
            return ProviderResult(
                provider="USGS Earthquake Feed",
                status="error",
                error=f"USGS feed returned HTTP {response.status_code}",
            )

        data = response.json()
        features = data.get("features") or []

        events: list[dict[str, Any]] = []
        for feat in features[:25]:
            props = feat.get("properties") or {}
            geom = feat.get("geometry") or {}
            coords = geom.get("coordinates") or [0.0, 0.0]

            epoch_ms = props.get("time")
            if epoch_ms:
                ts = datetime.fromtimestamp(epoch_ms / 1000.0, tz=timezone.utc).isoformat()
            else:
                ts = datetime.now(timezone.utc).isoformat()

            raw_id = feat.get("id") or props.get("code") or "quake"
            event_id = f"event_usgs_{raw_id}"

            events.append({
                "id": event_id,
                "title": props.get("title") or "Earthquake event",
                "category": "Natural Disaster",
                "location": props.get("place") or "Global",
                "latitude": float(coords[1]) if len(coords) > 1 else 0.0,
                "longitude": float(coords[0]) if len(coords) > 0 else 0.0,
                "timestamp": ts,
                "source": "USGS Earthquake Feed",
                "url": props.get("url"),
                "entities": ["USGS", props.get("place", "Earthquake")],
                "confidence": "CONFIRMED",
                "related_events": [],
                "status": "Recorded",
                "description": f"Magnitude {props.get('mag')} earthquake recorded near {props.get('place')}.",
            })

        return ProviderResult(
            provider="USGS Earthquake Feed",
            status="success" if events else "no_matches",
            data={
                "events": events,
                "count": len(events),
            },
        )
    except Exception as exc:
        return ProviderResult(
            provider="USGS Earthquake Feed",
            status="error",
            error=str(exc),
        )
