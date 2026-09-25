import hashlib
import json
import time
from datetime import datetime, timezone
import pytest
from fastapi.testclient import TestClient

from app import app
from database import repositories


client = TestClient(app)


def test_investigation_entity_and_evidence_linking():
    repositories.bootstrap()

    # Create investigation
    inv = repositories.create_investigation("Operation Blackout", "blackout.org")
    inv_id = inv["id"]

    # Create evidence
    ev = repositories.add_evidence(
        source="TestCollector",
        collector="test_col",
        raw_result={"domain": "blackout.org"},
        normalized_result={"target": "blackout.org", "type": "domain"},
        confidence="HIGH",
    )

    # Link evidence via API
    res_ev = client.post(f"/api/v1/investigations/{inv_id}/evidence", json={"evidence_id": ev["id"]})
    assert res_ev.status_code == 200

    # Link entity via API
    res_ent = client.post(f"/api/v1/investigations/{inv_id}/entities", json={"value": "blackout.org"})
    assert res_ent.status_code == 200

    # Retrieve detail
    res_detail = client.get(f"/api/v1/investigations/{inv_id}")
    assert res_detail.status_code == 200
    data = res_detail.json()["data"]
    assert ev["id"] in data["evidence"]
    assert len(data["entities"]) >= 1


def test_defensible_export_and_integrity_manifest():
    inv = repositories.create_investigation("Operation Custody", "custody.net")
    inv_id = inv["id"]

    ev = repositories.add_evidence(
        source="SecureCollector",
        collector="col_sec",
        raw_result={"finding": "critical"},
        normalized_result={"target": "custody.net", "finding": "critical"},
        confidence="CONFIRMED",
    )
    repositories.link_evidence_to_investigation(inv_id, ev["id"])

    response = client.get(f"/api/v1/investigations/{inv_id}/export")
    assert response.status_code == 200
    data = response.json()["data"]

    # Verify manifest fields
    assert "manifest_hash" in data
    assert data["hash_algorithm"] == "SHA-256"
    assert "integrity_notice" in data
    assert "tamper-evidence" in data["integrity_notice"].lower()

    # Verify manifest hash correctness
    bundle = data["bundle"]
    canonical_repr = json.dumps(bundle, sort_keys=True, default=str)
    expected_hash = hashlib.sha256(canonical_repr.encode("utf-8")).hexdigest()
    assert data["manifest_hash"] == expected_hash

    # Verify evidence inclusion
    assert len(bundle["evidence"]) == 1
    assert bundle["evidence"][0]["id"] == ev["id"]
    assert bundle["evidence"][0]["hash"] == ev["hash"]


def test_export_nonexistent_investigation_returns_404():
    response = client.get("/api/v1/investigations/CASE-NONEXISTENT-9999/export")
    assert response.status_code == 404


def test_investigation_diff_endpoint():
    inv = repositories.create_investigation("Operation Delta", "delta.io")
    inv_id = inv["id"]

    timestamp_before = "2026-09-01T00:00:00Z"
    timestamp_middle = "2026-09-20T00:00:00Z"

    # Add evidence now
    ev = repositories.add_evidence(
        source="DeltaCol",
        collector="col_delta",
        raw_result={"item": "new_finding"},
        normalized_result={"target": "delta.io"},
        confidence="MEDIUM",
    )
    repositories.link_evidence_to_investigation(inv_id, ev["id"])

    # Query diff with timestamp_before: should include the evidence
    diff_res1 = client.get(f"/api/v1/investigations/{inv_id}/diff", params={"since": timestamp_before})
    assert diff_res1.status_code == 200
    diff_data1 = diff_res1.json()["data"]
    assert diff_data1["diff_summary"]["new_evidence_count"] >= 1

    # Query diff with future timestamp: should return 0 new evidence
    future_time = "2099-01-01T00:00:00Z"
    diff_res2 = client.get(f"/api/v1/investigations/{inv_id}/diff", params={"since": future_time})
    assert diff_res2.status_code == 200
    diff_data2 = diff_res2.json()["data"]
    assert diff_data2["diff_summary"]["new_evidence_count"] == 0
