from __future__ import annotations

from datetime import datetime, timezone

from database import repositories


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


def list_event_feed() -> list[dict]:
    events = repositories.list_events()
    if not events:
        return seed_demo_events()
    return events

