import httpx
import pytest
from fastapi.testclient import TestClient

from app import app
from integrations.crtsh import lookup_crtsh
from integrations.gdelt import lookup_gdelt
from integrations.reliefweb import fetch_reliefweb_events
from integrations.usgs import fetch_usgs_events
from integrations.wayback import lookup_wayback


client = TestClient(app)


@pytest.mark.asyncio
async def test_crtsh_parses_subdomains():
    def handler(request: httpx.Request):
        return httpx.Response(
            200,
            json=[
                {"name_value": "api.example.com\n*.example.com"},
                {"name_value": "mail.example.com"},
                {"name_value": "unrelated.other.com"},
            ],
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as mock_client:
        res = await lookup_crtsh("example.com", client=mock_client)
        assert res.provider == "crt.sh"
        assert res.status == "success"
        subs = res.data["subdomains"]
        assert "api.example.com" in subs
        assert "mail.example.com" in subs
        assert "unrelated.other.com" not in subs


def test_domain_scan_uses_passive_crtsh(monkeypatch):
    from integrations.base import ProviderResult

    async def mock_crtsh(domain, client=None):
        return ProviderResult(
            provider="crt.sh",
            status="success",
            data={"domain": domain, "subdomains": ["dev.example.com", "api.example.com"], "count": 2, "mode": "PASSIVE"},
        )

    monkeypatch.setattr("api.osint.lookup_crtsh", mock_crtsh)
    response = client.post("/api/v1/domain", json={"domain": "example.com", "active": False})
    assert response.status_code == 200
    data = response.json()["data"]
    assert data["mode"] == "PASSIVE"
    assert "dev.example.com" in data["subdomains"]


@pytest.mark.asyncio
async def test_wayback_availability_and_timeline():
    def handler(request: httpx.Request):
        if "available" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "archived_snapshots": {
                        "closest": {
                            "status": "200",
                            "available": True,
                            "url": "http://web.archive.org/web/20230101/http://example.com",
                            "timestamp": "20230101000000",
                        }
                    }
                },
            )
        return httpx.Response(
            200,
            json=[
                ["timestamp", "original", "mimetype", "statuscode"],
                ["20230101000000", "http://example.com", "text/html", "200"],
            ],
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as mock_client:
        res = await lookup_wayback("example.com", client=mock_client)
        assert res.provider == "Wayback Machine"
        assert res.status == "success"
        assert res.data["available"] is True
        assert res.data["closest_snapshot"]["url"].startswith("http://web.archive.org")


@pytest.mark.asyncio
async def test_gdelt_doc_lookup():
    def handler(request: httpx.Request):
        return httpx.Response(
            200,
            json={
                "articles": [
                    {
                        "url": "https://news.example.com/article1",
                        "title": "Major Cybersecurity Breakthrough",
                        "seendate": "20260920T120000Z",
                        "domain": "news.example.com",
                        "language": "English",
                        "sourcecountry": "United States",
                    }
                ]
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as mock_client:
        res = await lookup_gdelt("cybersecurity", client=mock_client)
        assert res.provider == "GDELT"
        assert res.status == "success"
        assert res.data["count"] == 1
        assert res.data["articles"][0]["title"] == "Major Cybersecurity Breakthrough"


@pytest.mark.asyncio
async def test_usgs_earthquake_collector():
    def handler(request: httpx.Request):
        return httpx.Response(
            200,
            json={
                "features": [
                    {
                        "id": "nc739821",
                        "properties": {
                            "mag": 5.4,
                            "place": "12km NW of Petrolia, CA",
                            "time": 1726800000000,
                            "url": "https://earthquake.usgs.gov/earthquakes/eventpage/nc739821",
                            "title": "M 5.4 - 12km NW of Petrolia, CA",
                        },
                        "geometry": {
                            "coordinates": [-124.35, 40.40, 10.0],
                        },
                    }
                ]
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as mock_client:
        res = await fetch_usgs_events(client=mock_client)
        assert res.provider == "USGS Earthquake Feed"
        assert res.status == "success"
        assert res.data["count"] == 1
        event = res.data["events"][0]
        assert event["latitude"] == 40.40
        assert event["longitude"] == -124.35
        assert event["source"] == "USGS Earthquake Feed"


@pytest.mark.asyncio
async def test_reliefweb_collector():
    def handler(request: httpx.Request):
        return httpx.Response(
            200,
            json={
                "data": [
                    {
                        "id": "1001",
                        "fields": {
                            "name": "Tropical Cyclone Mocha",
                            "date": {"created": "2026-09-15T00:00:00+00:00"},
                            "country": [{"name": "Myanmar", "location": {"lat": 21.9, "lon": 95.9}}],
                            "type": [{"name": "Tropical Cyclone"}],
                            "url": "https://reliefweb.int/disaster/tc-mocha",
                            "description": "Severe cyclone affecting coastal regions.",
                        },
                    }
                ]
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as mock_client:
        res = await fetch_reliefweb_events(client=mock_client)
        assert res.provider == "ReliefWeb"
        assert res.status == "success"
        assert res.data["count"] == 1
        event = res.data["events"][0]
        assert event["title"] == "Tropical Cyclone Mocha"
        assert event["location"] == "Myanmar"
        assert event["latitude"] == 21.9
