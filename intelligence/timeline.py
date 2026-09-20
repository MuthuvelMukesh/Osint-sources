from __future__ import annotations

from database import repositories


def build_timeline() -> list[dict]:
    timeline = []
    for evidence in repositories.list_evidence():
        timeline.append(
            {
                "timestamp": evidence["observed_at"],
                "title": f"{evidence['collector']} observation",
                "description": f"Source: {evidence['source']} Confidence: {evidence['confidence']}",
                "source": evidence["source"],
                "confidence": evidence["confidence"],
            }
        )
    for event in repositories.list_events():
        timeline.append(
            {
                "timestamp": event["timestamp"],
                "title": event["title"],
                "description": event.get("status", "Reported"),
                "source": event["source"],
                "confidence": event["confidence"],
            }
        )
    return sorted(timeline, key=lambda item: item["timestamp"], reverse=True)

