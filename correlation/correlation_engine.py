from __future__ import annotations

import re
from collections import defaultdict

from .confidence import confidence_from_sources


TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,}")


def correlate_events(events: list[dict]) -> list[dict]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for event in events:
        title = event.get("title", "").lower()
        tokens = [token for token in TOKEN_RE.findall(title) if len(token) > 4]
        key = " ".join(sorted(tokens[:4])) or event.get("id", "")
        groups[key].append(event)

    correlated = []
    for idx, related in enumerate(groups.values(), start=1):
        if not related:
            continue
        sources = sorted({item.get("source", "unknown") for item in related})
        first = min(item.get("timestamp", "") for item in related)
        latest = max(item.get("timestamp", "") for item in related)
        correlated.append(
            {
                "id": f"EVENT-GROUP-{idx:05d}",
                "title": related[0].get("title", "Correlated event"),
                "sources": sources,
                "source_count": len(sources),
                "first_observed": first,
                "latest_update": latest,
                "confidence": confidence_from_sources(len(sources)),
                "status": "Reported" if len(sources) < 2 else "Possible same event",
                "events": [item.get("id") for item in related],
            }
        )
    return correlated

