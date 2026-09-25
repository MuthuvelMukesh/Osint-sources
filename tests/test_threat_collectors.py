import json
import httpx
import pytest
from fastapi.testclient import TestClient

from app import app
from integrations.feodotracker import lookup_feodotracker, clear_feodo_cache
from integrations.malwarebazaar import lookup_malwarebazaar
from integrations.threatfox import lookup_threatfox
from integrations.urlhaus import lookup_urlhaus


client = TestClient(app)


@pytest.mark.asyncio
async def test_urlhaus_success():
    def handler(request: httpx.Request):
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "urls": [
                    {
                        "url": "http://evil.example.com/payload.exe",
                        "url_status": "online",
                        "threat": "malware_download",
                        "tags": ["exe", "payload"],
                        "dateadded": "2026-09-20 12:00:00",
                        "reporter": "analyst1",
                    }
                ],
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as mock_client:
        result = await lookup_urlhaus("evil.example.com", client=mock_client)
        assert result.provider == "URLhaus"
        assert result.status == "success"
        assert result.data["match_count"] == 1
        assert result.data["matches"][0]["threat"] == "malware_download"


@pytest.mark.asyncio
async def test_urlhaus_no_matches():
    def handler(request: httpx.Request):
        return httpx.Response(200, json={"query_status": "no_results"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as mock_client:
        result = await lookup_urlhaus("safe.example.com", client=mock_client)
        assert result.status == "no_matches"
        assert result.data["match_count"] == 0


@pytest.mark.asyncio
async def test_threatfox_success():
    def handler(request: httpx.Request):
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "id": "12345",
                        "ioc": "198.51.100.2:8080",
                        "threat_type": "botnet_cc",
                        "threat_type_desc": "Botnet C&C",
                        "ioc_type": "ip:port",
                        "confidence_level": 90,
                        "first_seen": "2026-09-21 00:00:00",
                        "tags": ["mirai"],
                        "reporter": "abuse_ch",
                    }
                ],
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as mock_client:
        result = await lookup_threatfox("198.51.100.2", client=mock_client)
        assert result.provider == "ThreatFox"
        assert result.status == "success"
        assert result.data["match_count"] == 1
        assert result.data["matches"][0]["threat_type"] == "botnet_cc"


@pytest.mark.asyncio
async def test_malwarebazaar_success():
    def handler(request: httpx.Request):
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "sha256_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                        "file_name": "sample.exe",
                        "file_type": "exe",
                        "signature": "AgentTesla",
                        "first_seen": "2026-09-22 10:00:00",
                        "tags": ["rat"],
                    }
                ],
            },
        )

    transport = httpx.MockTransport(handler)
    test_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    async with httpx.AsyncClient(transport=transport) as mock_client:
        result = await lookup_malwarebazaar(test_hash, client=mock_client)
        assert result.provider == "MalwareBazaar"
        assert result.status == "success"
        assert result.data["match_count"] == 1
        assert result.data["matches"][0]["signature"] == "AgentTesla"


@pytest.mark.asyncio
async def test_malwarebazaar_skips_non_hash():
    result = await lookup_malwarebazaar("not_a_hash.com")
    assert result.status == "no_matches"
    assert result.data["query_status"] == "skipped_not_a_hash"


@pytest.mark.asyncio
async def test_feodotracker_success():
    clear_feodo_cache()
    def handler(request: httpx.Request):
        return httpx.Response(
            200,
            json=[
                {
                    "ip_address": "198.51.100.77",
                    "port": 443,
                    "status": "online",
                    "hostname": "c2.evil.com",
                    "as_number": 12345,
                    "as_name": "Test AS",
                    "country": "US",
                    "first_seen": "2026-09-20",
                    "malware": "QakBot",
                }
            ],
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as mock_client:
        result = await lookup_feodotracker("198.51.100.77", client=mock_client)
        assert result.provider == "Feodo Tracker"
        assert result.status == "success"
        assert result.data["match_count"] == 1
        assert result.data["matches"][0]["malware"] == "QakBot"


def test_threat_lookup_endpoint_no_matches(monkeypatch):
    from integrations.base import ProviderResult

    async def mock_clean(indicator, client=None):
        return ProviderResult(provider="MockProvider", status="no_matches", data={"matches": [], "match_count": 0})

    monkeypatch.setattr("api.osint.lookup_urlhaus", mock_clean)
    monkeypatch.setattr("api.osint.lookup_threatfox", mock_clean)
    monkeypatch.setattr("api.osint.lookup_malwarebazaar", mock_clean)
    monkeypatch.setattr("api.osint.lookup_feodotracker", mock_clean)

    response = client.post("/api/v1/threat", json={"value": "benign-site.com"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "success"
    assert payload["data"]["overall"] == "NO_MATCHES_FOUND"
    assert payload["data"]["confidence"] == "UNVERIFIED"
    assert payload["data"]["matching_sources_count"] == 0


def test_threat_lookup_endpoint_with_matches(monkeypatch):
    from integrations.base import ProviderResult

    async def mock_urlhaus(indicator, client=None):
        return ProviderResult(
            provider="URLhaus",
            status="success",
            data={"match_count": 1, "matches": [{"url": "http://evil.com/x"}]},
        )

    async def mock_threatfox(indicator, client=None):
        return ProviderResult(
            provider="ThreatFox",
            status="success",
            data={"match_count": 1, "matches": [{"ioc": "evil.com"}]},
        )

    async def mock_clean(indicator, client=None):
        return ProviderResult(provider="Mock", status="no_matches", data={"matches": [], "match_count": 0})

    monkeypatch.setattr("api.osint.lookup_urlhaus", mock_urlhaus)
    monkeypatch.setattr("api.osint.lookup_threatfox", mock_threatfox)
    monkeypatch.setattr("api.osint.lookup_malwarebazaar", mock_clean)
    monkeypatch.setattr("api.osint.lookup_feodotracker", mock_clean)

    response = client.post("/api/v1/threat", json={"value": "evil.com"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["data"]["matching_sources_count"] == 2
    assert payload["data"]["overall"] == "THREAT_DETECTED_MEDIUM"
    assert payload["data"]["confidence"] == "MEDIUM"
