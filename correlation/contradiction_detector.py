from __future__ import annotations

from typing import Any


IGNORE_VALUES = {"", "n/a", "none", "unknown", "null", "false", "true", "[]", "{}"}


def _extract_comparable_attributes(evidence: dict[str, Any]) -> dict[str, Any]:
    attrs: dict[str, Any] = {}
    norm = evidence.get("normalized_result") or {}
    res = norm.get("result") or evidence.get("raw_result") or {}

    if not isinstance(res, dict):
        return attrs

    # WHOIS
    whois_data = res.get("whois") or {}
    if isinstance(whois_data, dict):
        if whois_data.get("registrar"):
            attrs["registrar"] = str(whois_data["registrar"]).strip().lower()
        if whois_data.get("country"):
            attrs["country"] = str(whois_data["country"]).strip().upper()
        if whois_data.get("creation_date"):
            attrs["creation_date"] = str(whois_data["creation_date"]).strip()[:10]

    # Geolocation / Phone / Profile
    if res.get("country"):
        attrs["country"] = str(res["country"]).strip().upper()
    elif res.get("country_name"):
        attrs["country"] = str(res["country_name"]).strip().upper()
    elif res.get("country_region"):
        attrs["country"] = str(res["country_region"]).strip().upper()

    if res.get("carrier"):
        attrs["carrier"] = str(res["carrier"]).strip().lower()

    if res.get("asn"):
        attrs["asn"] = str(res["asn"]).strip()

    if "disposable" in res:
        attrs["disposable"] = str(res["disposable"]).lower()

    # Filter out empty or placeholder values
    return {k: v for k, v in attrs.items() if str(v).strip().lower() not in IGNORE_VALUES}


def detect_contradictions_in_evidence(evidence_records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Scans a list of evidence records and flags conflicting assertions on the same entity attributes.
    Returns a list of contradiction objects surfacing both claims, sources, and timestamps.
    """
    contradictions: list[dict[str, Any]] = []

    # Map attribute -> list of (evidence_record, extracted_value)
    attribute_claims: dict[str, list[tuple[dict[str, Any], Any]]] = {}

    for record in evidence_records:
        attrs = _extract_comparable_attributes(record)
        for attr, val in attrs.items():
            if attr not in attribute_claims:
                attribute_claims[attr] = []
            attribute_claims[attr].append((record, val))

    seen_pairs = set()

    for attr, claims in attribute_claims.items():
        for i in range(len(claims)):
            for j in range(i + 1, len(claims)):
                ev_a, val_a = claims[i]
                ev_b, val_b = claims[j]

                # If values conflict
                if str(val_a).strip().lower() != str(val_b).strip().lower():
                    pair_key = tuple(sorted([ev_a["id"], ev_b["id"]])) + (attr,)
                    if pair_key in seen_pairs:
                        continue
                    seen_pairs.add(pair_key)

                    contradictions.append({
                        "attribute": attr,
                        "confidence": "CONFLICTING",
                        "claim_a": {
                            "evidence_id": ev_a["id"],
                            "source": ev_a.get("source", "Unknown"),
                            "collector": ev_a.get("collector", "Unknown"),
                            "value": val_a,
                            "observed_at": ev_a.get("observed_at"),
                        },
                        "claim_b": {
                            "evidence_id": ev_b["id"],
                            "source": ev_b.get("source", "Unknown"),
                            "collector": ev_b.get("collector", "Unknown"),
                            "value": val_b,
                            "observed_at": ev_b.get("observed_at"),
                        },
                        "reason": f"Contradiction detected for '{attr}': '{val_a}' ({ev_a.get('source')}) vs '{val_b}' ({ev_b.get('source')})",
                    })

    return contradictions
