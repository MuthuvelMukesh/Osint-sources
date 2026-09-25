from __future__ import annotations

import httpx
from typing import Any
from urllib.parse import quote

from core.config import settings
from .base import ProviderResult


CRTSH_BASE_URL = "https://crt.sh/"


async def lookup_crtsh(domain: str, client: httpx.AsyncClient | None = None) -> ProviderResult:
    target = domain.strip().lower().rstrip(".")
    if "://" in target:
        target = target.split("://", 1)[1].split("/")[0]

    url = f"{CRTSH_BASE_URL}?q=%25.{quote(target)}&output=json"
    headers = {"User-Agent": settings.user_agent}

    try:
        if client is not None:
            response = await client.get(url, headers=headers, timeout=settings.request_timeout)
        else:
            async with httpx.AsyncClient(timeout=settings.request_timeout) as http_client:
                response = await http_client.get(url, headers=headers)

        if response.status_code != 200:
            return ProviderResult(
                provider="crt.sh",
                status="error",
                error=f"crt.sh returned HTTP {response.status_code}",
            )

        data = response.json()
        if not isinstance(data, list):
            return ProviderResult(
                provider="crt.sh",
                status="no_matches",
                data={"domain": target, "subdomains": [], "count": 0},
            )

        subdomains: set[str] = set()
        for item in data:
            name_val = item.get("name_value", "")
            for name in name_val.split("\n"):
                clean = name.strip().lower().lstrip("*.")
                if clean and (clean == target or clean.endswith(f".{target}")):
                    subdomains.add(clean)

        sorted_subdomains = sorted(subdomains)
        return ProviderResult(
            provider="crt.sh",
            status="success" if sorted_subdomains else "no_matches",
            data={
                "domain": target,
                "subdomains": sorted_subdomains,
                "count": len(sorted_subdomains),
                "mode": "PASSIVE",
            },
        )
    except Exception as exc:
        return ProviderResult(
            provider="crt.sh",
            status="error",
            error=str(exc),
        )
