from __future__ import annotations


CONFIDENCE_LEVELS = ("CONFIRMED", "HIGH", "MEDIUM", "LOW", "UNVERIFIED", "CONFLICTING")


def confidence_from_sources(source_count: int, conflict: bool = False, confirmed: bool = False) -> str:
    if conflict:
        return "CONFLICTING"
    if confirmed:
        return "CONFIRMED"
    if source_count >= 3:
        return "HIGH"
    if source_count == 2:
        return "MEDIUM"
    if source_count == 1:
        return "LOW"
    return "UNVERIFIED"


def numeric_confidence(level: str) -> float:
    return {
        "CONFIRMED": 1.0,
        "HIGH": 0.85,
        "MEDIUM": 0.65,
        "LOW": 0.4,
        "UNVERIFIED": 0.2,
        "CONFLICTING": 0.1,
    }.get(level.upper(), 0.2)

