import asyncio
import httpx
import pytest
from fastapi.testclient import TestClient

from app import app
from core.batch_manager import process_batch_job
from core.stream_bus import stream_bus
from sdk import OSINTClient


client = TestClient(app)


def test_batch_submission_and_polling():
    # Submit batch
    res = client.post(
        "/api/v1/batch",
        json={
            "jobs": [
                {"type": "domain", "value": "example.com"},
                {"type": "threat", "value": "clean-indicator.com"},
            ]
        },
    )
    assert res.status_code == 200
    data = res.json()["data"]
    job_id = data["job_id"]
    assert job_id.startswith("batch_")
    assert data["total_jobs"] == 2

    # Poll status immediately
    status_res = client.get(f"/api/v1/batch/{job_id}")
    assert status_res.status_code == 200
    job_status = status_res.json()["data"]
    assert job_status["job_id"] == job_id
    assert job_status["status"] in ("pending", "processing", "completed")


@pytest.mark.asyncio
async def test_batch_processing_execution(monkeypatch):
    from core.batch_manager import create_batch_job, get_batch_job
    import api.osint as api_osint

    async def mock_threat(req):
        return {"data": {"indicator": req.value, "overall": "NO_MATCHES_FOUND"}}

    async def mock_domain(req):
        return {"data": {"domain": req.domain, "subdomains": []}}

    monkeypatch.setattr(api_osint, "threat_lookup", mock_threat)
    monkeypatch.setattr(api_osint, "scan_domain", mock_domain)

    job_rec = create_batch_job(
        [
            {"type": "threat", "value": "127.0.0.1"},
            {"type": "domain", "value": "example.com"},
        ]
    )
    job_id = job_rec["job_id"]

    await process_batch_job(job_id)

    updated = get_batch_job(job_id)
    assert updated is not None
    assert updated["status"] == "completed"
    assert updated["completed_count"] == 2
    assert len(updated["results"]) == 2


def test_sse_investigation_stream_connect():
    with client.stream("GET", "/api/v1/investigations/CASE-2026-TEST/stream?limit=1") as stream:
        lines = []
        for line in stream.iter_lines():
            if line:
                lines.append(line)
        assert any("connect" in l for l in lines)


def test_python_sdk_methods(monkeypatch):
    def handler(request: httpx.Request):
        url_str = str(request.url)
        if "/api/v1/evidence" in url_str:
            return httpx.Response(200, json={"status": "success", "data": [{"id": "ev_1", "source": "Test"}]})
        if "/api/v1/graph" in url_str:
            return httpx.Response(200, json={"status": "success", "data": {"nodes": [], "edges": []}})
        if "/api/v1/domain" in url_str:
            return httpx.Response(200, json={"status": "success", "data": {"domain": "example.com", "subdomains": []}})
        if "/api/v1/relationships" in url_str and "explain" in url_str:
            return httpx.Response(200, json={"status": "success", "data": {"relationship_id": "rel_1", "reason": "HIGH"}})
        if "/api/v1/batch" in url_str:
            return httpx.Response(200, json={"status": "success", "data": {"job_id": "batch_123", "status": "completed"}})
        return httpx.Response(404, json={"detail": "Not found"})

    transport = httpx.MockTransport(handler)
    orig_client = httpx.Client
    monkeypatch.setattr(
        httpx,
        "Client",
        lambda *args, **kwargs: orig_client(*args, transport=transport, **kwargs),
    )

    sdk_client = OSINTClient("http://localhost:8000", api_key="osint_testkey")

    evidence = sdk_client.get_evidence()
    assert isinstance(evidence, list)
    assert evidence[0]["id"] == "ev_1"

    graph = sdk_client.get_graph()
    assert "nodes" in graph
    assert "edges" in graph

    domain = sdk_client.scan_domain("example.com")
    assert domain["domain"] == "example.com"

    explain = sdk_client.explain_relationship("rel_1")
    assert explain["reason"] == "HIGH"

