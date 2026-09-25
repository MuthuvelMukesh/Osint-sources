import httpx
import pytest
from fastapi.testclient import TestClient

from app import app
from database import repositories
from intelligence.summarizer import generate_grounded_summary


client = TestClient(app)


def test_summarizer_refuses_when_ollama_not_configured(monkeypatch):
    # Ensure OSINT_OLLAMA_URL is unset/empty
    monkeypatch.delenv("OSINT_OLLAMA_URL", raising=False)

    inv = repositories.create_investigation("Case Unconfigured LLM", "target.com")

    # Hit the summarize endpoint
    response = client.post(f"/api/v1/investigations/{inv['id']}/summarize")

    # Must return 501 Not Implemented / Service Unavailable explaining optional setup
    assert response.status_code == 501
    detail = response.json()["detail"]
    assert "not configured" in detail.lower()
    assert "optional" in detail.lower()
    assert "OSINT_OLLAMA_URL" in detail


@pytest.mark.asyncio
async def test_summarizer_generates_grounded_citations(monkeypatch):
    monkeypatch.setenv("OSINT_OLLAMA_URL", "http://mock-ollama:11434")
    monkeypatch.setenv("OSINT_OLLAMA_MODEL", "llama3.2")

    inv = {"id": "CASE-101", "title": "Phishing Takedown", "target": "phish.example.com"}
    ev_records = [
        {
            "id": "evidence_abc123",
            "source": "DomainOSINT",
            "confidence": "HIGH",
            "observed_at": "2026-09-20T12:00:00Z",
            "normalized_result": {"domain": "phish.example.com", "subdomains": ["login.phish.example.com"]},
        },
        {
            "id": "evidence_def456",
            "source": "ThreatFox",
            "confidence": "HIGH",
            "observed_at": "2026-09-21T12:00:00Z",
            "normalized_result": {"ioc": "phish.example.com", "threat_type": "phishing"},
        },
    ]

    def handler(request: httpx.Request):
        payload = request.read().decode()
        # Verify prompt requires strict inline citations and only provided evidence
        assert "EVIDENCE RECORDS" in payload
        assert "evidence_abc123" in payload
        assert "evidence_def456" in payload
        assert "CRITICAL RULES" in payload

        return httpx.Response(
            200,
            json={
                "response": (
                    "The target domain phish.example.com was identified with an active subdomain "
                    "login.phish.example.com [evidence_abc123]. The threat feed ThreatFox confirmed "
                    "a phishing threat associated with this domain [evidence_def456]."
                )
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as mock_client:
        res = await generate_grounded_summary(inv, ev_records, client=mock_client)
        assert res["investigation_id"] == "CASE-101"
        assert "evidence_abc123" in res["cited_evidence_ids"]
        assert "evidence_def456" in res["cited_evidence_ids"]
        assert len(res["cited_evidence_ids"]) == 2


def test_summarizer_endpoint_handles_unreachable_daemon(monkeypatch):
    monkeypatch.setenv("OSINT_OLLAMA_URL", "http://127.0.0.1:54321")  # Unreachable port

    inv = repositories.create_investigation("Case Unreachable", "unreachable.org")
    response = client.post(f"/api/v1/investigations/{inv['id']}/summarize")

    assert response.status_code == 501
    detail = response.json()["detail"]
    assert "unreachable" in detail.lower()
