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
    assert sources["Shodan"]["status"] in ("optional", "unsupported_no_free_tier")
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


def test_ssrf_rejects_private_and_metadata_addresses(monkeypatch):
    from core.security import resolve_and_validate, validate_public_url

    # Loopback and private IP literals
    with pytest.raises(ValidationError):
        validate_public_url("http://127.0.0.1/admin")

    with pytest.raises(ValidationError):
        validate_public_url("http://10.0.0.1/secret")

    with pytest.raises(ValidationError):
        validate_public_url("http://169.254.169.254/latest/meta-data/")

    # Hostname resolving to private IP via mocked socket.getaddrinfo
    def mock_getaddrinfo(host, port):
        return [(2, 1, 0, "", ("192.168.1.50", 0))]

    monkeypatch.setattr("socket.getaddrinfo", mock_getaddrinfo)
    with pytest.raises(ValidationError) as exc:
        resolve_and_validate("internal-corp.local")
    assert "Internal/non-public" in str(exc.value)


def test_rate_limiter_middleware_triggers_429():
    from core.rate_limit import limiter

    # Save original max
    orig_max = limiter.max_requests
    limiter.max_requests = 3
    test_headers = {"X-Forwarded-For": "198.51.100.99"}

    try:
        # First 3 requests succeed
        for _ in range(3):
            res = client.get("/api/v1/sources", headers=test_headers)
            assert res.status_code == 200

        # 4th request exceeds rate limit
        res = client.get("/api/v1/sources", headers=test_headers)
        assert res.status_code == 429
        assert "Retry-After" in res.headers
        assert res.headers["Retry-After"] == str(limiter.window_seconds)
    finally:
        limiter.max_requests = orig_max


def test_api_key_auth_flow():
    from database.repositories import get_connection

    # Ensure clean api_keys state first
    with get_connection() as conn:
        conn.execute("DELETE FROM api_keys")
        conn.commit()

    try:
        # 1. Bootstrap endpoint generates first key
        res = client.post("/api/v1/keys", json={"label": "test_admin"})
        assert res.status_code == 200
        data = res.json()["data"]
        raw_key = data["key"]
        assert raw_key.startswith("osint_")

        # 2. POST without key now returns 401
        unauthed = client.post("/api/v1/dorks", json={"value": "example.com"})
        assert unauthed.status_code == 401
        assert "X-API-Key" in unauthed.json()["detail"]

        # 3. POST with invalid key returns 401
        bad_key = client.post("/api/v1/dorks", json={"value": "example.com"}, headers={"X-API-Key": "invalid_key"})
        assert bad_key.status_code == 401

        # 4. POST with valid key succeeds
        authed = client.post("/api/v1/dorks", json={"value": "example.com"}, headers={"X-API-Key": raw_key})
        assert authed.status_code == 200

        # 5. GET routes stay open without key
        get_res = client.get("/api/v1/sources")
        assert get_res.status_code == 200

        # 6. Bootstrap again without key is rejected with 401
        second_boot = client.post("/api/v1/keys", json={"label": "second"})
        assert second_boot.status_code == 401

        # 7. Authenticated call to /api/v1/keys can create additional keys
        second_key_res = client.post("/api/v1/keys", json={"label": "second"}, headers={"X-API-Key": raw_key})
        assert second_key_res.status_code == 200
    finally:
        # Clean up so other tests run unconstrained
        with get_connection() as conn:
            conn.execute("DELETE FROM api_keys")
            conn.commit()

