from __future__ import annotations


def evidence_grounded_summary(evidence: list[dict], entities: list[dict], relationships: list[dict]) -> dict:
    return {
        "summary": "This brief summarizes only stored evidence, entities, and relationships. No facts are inferred without source records.",
        "key_findings": [
            f"{len(entities)} entities recorded",
            f"{len(relationships)} relationships recorded",
            f"{len(evidence)} evidence records preserved",
        ],
        "limitations": [
            "Live third-party feeds may be unavailable or rate limited.",
            "Username matches are potential correlations, not identity proof.",
            "Active reconnaissance is disabled unless explicitly enabled.",
        ],
        "evidence_ids": [item["id"] for item in evidence[:20]],
    }

