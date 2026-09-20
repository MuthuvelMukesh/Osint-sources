from __future__ import annotations

from core.security import classify_indicator
from database import repositories
from .confidence import numeric_confidence


def resolve_entity(value: str, sources: list[str] | None = None, confidence: str = "LOW") -> dict:
    entity_type = classify_indicator(value)
    return repositories.upsert_entity(entity_type, value.strip(), numeric_confidence(confidence), sources or ["manual"])


def entities_from_scan(target: str, scan_type: str, result: dict, source: str) -> list[dict]:
    entities = [repositories.upsert_entity(scan_type.upper(), target, 0.85, [source])]
    if scan_type == "domain":
        for subdomain in result.get("subdomains", []):
            entities.append(repositories.upsert_entity("DOMAIN", subdomain, 0.65, [source]))
    if scan_type == "email" and "@" in target:
        username, domain = target.split("@", 1)
        entities.append(repositories.upsert_entity("USERNAME", username, 0.4, [source]))
        entities.append(repositories.upsert_entity("DOMAIN", domain, 0.65, [source]))
    if scan_type == "ip" and result.get("reverse_dns") and result["reverse_dns"] != "No PTR record":
        entities.append(repositories.upsert_entity("DOMAIN", result["reverse_dns"], 0.55, [source]))
    return entities

