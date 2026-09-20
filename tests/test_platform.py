from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ["OSINT_DB_PATH"] = str(Path("test_osint_platform.db"))

from app import app  # noqa: E402
from core.exceptions import ValidationError  # noqa: E402
from core.security import classify_indicator, normalize_domain, normalize_email, normalize_ip  # noqa: E402
from correlation.confidence import confidence_from_sources  # noqa: E402
from integrations.registry import list_sources  # noqa: E402


client = TestClient(app)


def test_validation_helpers_accept_expected_indicators():
    assert normalize_email("Analyst@Example.COM") == "analyst@example.com"
    assert normalize_domain("https://Example.com/path") == "example.com"
    assert normalize_ip("8.8.8.8") == "8.8.8.8"
    assert classify_indicator("example.com") == "DOMAIN"


def test_validation_rejects_bad_domain():
    with pytest.raises(ValidationError):
        normalize_domain("not a domain")


def test_confidence_levels_do_not_overstate_single_source():
    assert confidence_from_sources(0) == "UNVERIFIED"
    assert confidence_from_sources(1) == "LOW"
    assert confidence_from_sources(3) == "HIGH"
    assert confidence_from_sources(2, conflict=True) == "CONFLICTING"


def test_source_registry_marks_optional_paid_style_services_as_optional_not_core():
    sources = {source["name"]: source for source in list_sources()}
    assert sources["DNS Resolver"]["requires_api_key"] is False
    assert sources["Shodan"]["status"] == "optional"
    assert sources["Shodan"]["requires_api_key"] is True


def test_health_endpoint_requires_no_keys():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["api_keys_required"] is False


def test_sources_endpoint_returns_registry():
    response = client.get("/api/v1/sources")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "success"
    assert any(source["name"] == "crt.sh" for source in payload["data"])


def test_active_port_scan_blocked_by_default():
    response = client.post("/api/v1/ip", json={"ip": "8.8.8.8", "skip_portscan": False})
    assert response.status_code == 403
    assert "disabled" in response.json()["detail"].lower()


def test_dork_generation_is_passive():
    response = client.post("/api/v1/dorks", json={"value": "example.com"})
    assert response.status_code == 200
    queries = response.json()["data"]["queries"]
    assert "site:example.com filetype:pdf" in queries
