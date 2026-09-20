from __future__ import annotations

from database import repositories


def relate_entities(source_entity: dict, target_entity: dict, relationship: str, confidence: str, evidence_ids: list[str]) -> dict:
    return repositories.add_relationship(
        source=source_entity["id"],
        target=target_entity["id"],
        relationship=relationship,
        confidence=confidence,
        evidence=evidence_ids,
    )

