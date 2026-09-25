from __future__ import annotations

import httpx
from typing import Any


class OSINTClientError(Exception):
    def __init__(self, message: str, status_code: int | None = None, response_body: Any = None):
        super().__init__(message)
        self.status_code = status_code
        self.response_body = response_body


class OSINTClient:
    """
    Lightweight Python client SDK for the OSINT Intelligence Platform.
    Handles X-API-Key authentication and transparent envelope unwrapping.
    """

    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        api_key: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        return headers

    def _unwrap(self, response: httpx.Response) -> Any:
        try:
            payload = response.json()
        except Exception:
            payload = response.text

        if response.status_code >= 400:
            detail = payload.get("detail") if isinstance(payload, dict) else str(payload)
            raise OSINTClientError(
                f"API Error ({response.status_code}): {detail}",
                status_code=response.status_code,
                response_body=payload,
            )

        if isinstance(payload, dict) and "data" in payload and "status" in payload:
            return payload["data"]

        return payload

    def scan_domain(self, domain: str, active: bool = False) -> dict[str, Any]:
        """Run passive (or active if enabled) domain intelligence."""
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.base_url}/api/v1/domain",
                json={"domain": domain, "active": active},
                headers=self._headers(),
            )
            return self._unwrap(resp)

    def scan_email(self, email: str) -> dict[str, Any]:
        """Scan email address for breach indicators and domain records."""
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.base_url}/api/v1/email",
                json={"email": email},
                headers=self._headers(),
            )
            return self._unwrap(resp)

    def scan_ip(self, ip: str, skip_portscan: bool = True) -> dict[str, Any]:
        """Scan IP address for geolocation, reverse DNS, and optional port scan."""
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.base_url}/api/v1/ip",
                json={"ip": ip, "skip_portscan": skip_portscan},
                headers=self._headers(),
            )
            return self._unwrap(resp)

    def scan_threat(self, indicator: str) -> dict[str, Any]:
        """Check threat feeds (URLhaus, ThreatFox, MalwareBazaar, Feodo Tracker)."""
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.base_url}/api/v1/threat",
                json={"value": indicator},
                headers=self._headers(),
            )
            return self._unwrap(resp)

    def get_evidence(self) -> list[dict[str, Any]]:
        """Retrieve stored evidence records."""
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(
                f"{self.base_url}/api/v1/evidence",
                headers=self._headers(),
            )
            return self._unwrap(resp)

    def get_graph(self) -> dict[str, Any]:
        """Retrieve full entity graph (nodes and edges)."""
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(
                f"{self.base_url}/api/v1/graph",
                headers=self._headers(),
            )
            return self._unwrap(resp)

    def explain_relationship(self, relationship_id: str) -> dict[str, Any]:
        """Get the full evidence chain and reasoning for a relationship."""
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(
                f"{self.base_url}/api/v1/relationships/{relationship_id}/explain",
                headers=self._headers(),
            )
            return self._unwrap(resp)

    def start_batch(self, jobs: list[dict[str, str]], investigation_id: str | None = None) -> dict[str, Any]:
        """Submit a batch of indicators for asynchronous processing."""
        with httpx.Client(timeout=self.timeout) as client:
            params = {"investigation_id": investigation_id} if investigation_id else None
            resp = client.post(
                f"{self.base_url}/api/v1/batch",
                json={"jobs": jobs},
                params=params,
                headers=self._headers(),
            )
            return self._unwrap(resp)

    def get_batch_status(self, job_id: str) -> dict[str, Any]:
        """Check status and results of an async batch job."""
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(
                f"{self.base_url}/api/v1/batch/{job_id}",
                headers=self._headers(),
            )
            return self._unwrap(resp)

    # --- Async Support ---

    async def a_scan_domain(self, domain: str, active: bool = False) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(
                f"{self.base_url}/api/v1/domain",
                json={"domain": domain, "active": active},
                headers=self._headers(),
            )
            return self._unwrap(resp)

    async def a_get_evidence(self) -> list[dict[str, Any]]:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.get(
                f"{self.base_url}/api/v1/evidence",
                headers=self._headers(),
            )
            return self._unwrap(resp)

    async def a_explain_relationship(self, relationship_id: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.get(
                f"{self.base_url}/api/v1/relationships/{relationship_id}/explain",
                headers=self._headers(),
            )
            return self._unwrap(resp)
