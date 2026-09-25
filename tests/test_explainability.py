import pytest
from fastapi.testclient import TestClient

from app import app
from correlation.confidence import propagate_confidence
from correlation.contradiction_detector import detect_contradictions_in_evidence
from database import repositories


client = TestClient(app)


def test_propagate_confidence_weakest_link():
    # HIGH -> LOW chain must report as LOW, not HIGH
    assert propagate_confidence(["HIGH", "LOW"]) == "LOW"
    assert propagate_confidence(["LOW", "HIGH"]) == "LOW"

    # Chains with CONFIRMED, HIGH, MEDIUM
    assert propagate_confidence(["CONFIRMED", "HIGH"]) == "HIGH"
    assert propagate_confidence(["CONFIRMED", "HIGH", "MEDIUM"]) == "MEDIUM"

    # Conflicting anywhere yields CONFLICTING
    assert propagate_confidence(["HIGH", "CONFLICTING", "CONFIRMED"]) == "CONFLICTING"

    # Empty chain yields UNVERIFIED
    assert propagate_confidence([]) == "UNVERIFIED"


def test_relationships_retain_all_evidence_ids():
    import uuid
    repositories.bootstrap()
    u = uuid.uuid4().hex[:8]
    src = f"entity_dom_1_{u}"
    dst = f"entity_dom_2_{u}"

    # Step 1: Add first evidence and relationship
    ev1 = repositories.add_evidence(
        source="SourceA",
        collector="colA",
        raw_result={"whois": {"registrar": "GoDaddy"}},
        normalized_result={"target": "example.com", "result": {"whois": {"registrar": "GoDaddy"}}},
        confidence="HIGH",
    )
    rel = repositories.add_relationship(
        source=src,
        target=dst,
        relationship="same_network",
        confidence="HIGH",
        evidence=[ev1["id"]],
    )
    assert rel["evidence"] == [ev1["id"]]

    # Step 2: Add second evidence and update relationship
    ev2 = repositories.add_evidence(
        source="SourceB",
        collector="colB",
        raw_result={"whois": {"registrar": "GoDaddy"}},
        normalized_result={"target": "example.com", "result": {"whois": {"registrar": "GoDaddy"}}},
        confidence="HIGH",
    )
    rel_updated = repositories.add_relationship(
        source=src,
        target=dst,
        relationship="same_network",
        confidence="HIGH",
        evidence=[ev2["id"]],
    )

    # Must contain BOTH ev1 and ev2, not just ev2
    assert ev1["id"] in rel_updated["evidence"]
    assert ev2["id"] in rel_updated["evidence"]
    assert len(rel_updated["evidence"]) == 2


def test_contradiction_detector_flags_conflicting_attributes():
    ev_a = {
        "id": "ev_whois_us",
        "source": "WHOIS-Registry-A",
        "collector": "whois_collector",
        "observed_at": "2026-09-20T10:00:00Z",
        "normalized_result": {
            "result": {
                "country": "US",
                "whois": {"country": "US", "creation_date": "2020-01-01"},
            }
        },
    }
    ev_b = {
        "id": "ev_whois_ru",
        "source": "WHOIS-Registry-B",
        "collector": "whois_collector",
        "observed_at": "2026-09-21T10:00:00Z",
        "normalized_result": {
            "result": {
                "country": "RU",
                "whois": {"country": "RU", "creation_date": "2024-05-01"},
            }
        },
    }

    contradictions = detect_contradictions_in_evidence([ev_a, ev_b])
    assert len(contradictions) >= 1
    # Check that conflicting claims are surfaced side by side
    country_conflict = next(c for c in contradictions if c["attribute"] == "country")
    assert country_conflict["confidence"] == "CONFLICTING"
    assert country_conflict["claim_a"]["value"] in ("US", "RU")
    assert country_conflict["claim_b"]["value"] in ("US", "RU")
    assert country_conflict["claim_a"]["source"] != country_conflict["claim_b"]["source"]


def test_explain_relationship_endpoint():
    # Set up evidence and a relationship
    ev1 = repositories.add_evidence(
        source="Collector Alpha",
        collector="alpha_col",
        raw_result={"detail": "alpha claim"},
        normalized_result={"target": "target1", "result": {"carrier": "Verizon"}},
        confidence="HIGH",
    )
    ev2 = repositories.add_evidence(
        source="Collector Beta",
        collector="beta_col",
        raw_result={"detail": "beta claim"},
        normalized_result={"target": "target1", "result": {"carrier": "Verizon"}},
        confidence="MEDIUM",
    )
    rel = repositories.add_relationship(
        source="entity_alpha",
        target="entity_beta",
        relationship="associated_carrier",
        confidence="MEDIUM",
        evidence=[ev1["id"], ev2["id"]],
    )

    response = client.get(f"/api/v1/relationships/{rel['id']}/explain")
    assert response.status_code == 200
    data = response.json()["data"]

    assert data["relationship_id"] == rel["id"]
    assert data["evidence_count"] == 2
    assert "corroborate" in data["reason"].lower()
    assert len(data["evidence_chain"]) == 2
    assert data["evidence_chain"][0]["source"] in ("Collector Alpha", "Collector Beta")


def test_explain_relationship_with_contradictions():
    ev_a = repositories.add_evidence(
        source="Registrar X",
        collector="col_x",
        raw_result={},
        normalized_result={"result": {"country": "US"}},
        confidence="HIGH",
    )
    ev_b = repositories.add_evidence(
        source="Registrar Y",
        collector="col_y",
        raw_result={},
        normalized_result={"result": {"country": "DE"}},
        confidence="HIGH",
    )
    rel = repositories.add_relationship(
        source="entity_x",
        target="entity_y",
        relationship="conflicted_rel",
        confidence="HIGH",
        evidence=[ev_a["id"], ev_b["id"]],
    )

    response = client.get(f"/api/v1/relationships/{rel['id']}/explain")
    assert response.status_code == 200
    data = response.json()["data"]

    assert data["computed_confidence"] == "CONFLICTING"
    assert "CONFLICTING" in data["reason"]
    assert len(data["contradictions"]) > 0


def test_explain_nonexistent_relationship():
    response = client.get("/api/v1/relationships/rel_nonexistent_12345/explain")
    assert response.status_code == 404
