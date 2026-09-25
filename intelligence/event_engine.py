import asyncio
from datetime import datetime, timezone

from database import repositories
from integrations.reliefweb import fetch_reliefweb_events
from integrations.usgs import fetch_usgs_events


def seed_demo_events() -> list[dict]:
    now = datetime.now(timezone.utc).isoformat()
    events = [
        {
            "id": "event_usgs_sample",
            "title": "Public earthquake feed available",
            "category": "Natural Disaster",
            "location": "Global",
            "latitude": 0.0,
            "longitude": 0.0,
            "timestamp": now,
            "source": "USGS Earthquake Feed",
            "url": "https://earthquake.usgs.gov/earthquakes/feed/",
            "entities": ["USGS"],
            "confidence": "LOW",
            "related_events": [],
            "status": "Source configured",
            "description": "Placeholder event proving geospatial event schema without fabricating live incident details.",
        },
        {
            "id": "event_gdelt_sample",
            "title": "GDELT global news source configured",
            "category": "Geopolitical",
            "location": "Global",
            "latitude": 20.0,
            "longitude": 0.0,
            "timestamp": now,
            "source": "GDELT",
            "url": "https://www.gdeltproject.org",
            "entities": ["GDELT"],
            "confidence": "LOW",
            "related_events": [],
            "status": "Source configured",
            "description": "Configuration marker, not a claim about a real-world event.",
        },
    ]
    for event in events:
        repositories.save_event(event)
    return events


async def refresh_live_events() -> list[dict]:
    """Fetch live events from real USGS and ReliefWeb collectors and persist to DB"""
    saved_events: list[dict] = []
    res_usgs, res_rw = await asyncio.gather(
        fetch_usgs_events(),
        fetch_reliefweb_events(),
        return_exceptions=True,
    )

    if not isinstance(res_usgs, Exception) and res_usgs.status == "success":
        for ev in res_usgs.data.get("events", []):
            repositories.save_event(ev)
            saved_events.append(ev)

    if not isinstance(res_rw, Exception) and res_rw.status == "success":
        for ev in res_rw.data.get("events", []):
            repositories.save_event(ev)
            saved_events.append(ev)

    return saved_events


def list_event_feed() -> list[dict]:
    events = repositories.list_events()
    if not events:
        return seed_demo_events()
    return events


