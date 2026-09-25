from __future__ import annotations


CONFIDENCE_LEVELS = ("CONFIRMED", "HIGH", "MEDIUM", "LOW", "UNVERIFIED", "CONFLICTING")

CONFIDENCE_RANK = {
    "CONFLICTING": 0,
    "UNVERIFIED": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CONFIRMED": 5,
}

CONFIDENCE_BY_RANK = {v: k for k, v in CONFIDENCE_RANK.items()}


def propagate_confidence(path: list[str]) -> str:
    """
    Computes the confidence of an inferred multi-hop relationship as the
    minimum (weakest-link) confidence across the chain of evidence.
    E.g. a HIGH -> LOW chain reports as LOW, not HIGH.
    """
    if not path:
        return "UNVERIFIED"

    min_rank = min(CONFIDENCE_RANK.get(level.strip().upper(), 1) for level in path)
    return CONFIDENCE_BY_RANK.get(min_rank, "UNVERIFIED")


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

