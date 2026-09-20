from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal


SourceType = Literal["free", "open_source", "public_data", "free_api", "free_community_feed", "local_tool", "optional_api"]


@dataclass(frozen=True)
class SourceDefinition:
    name: str
    category: str
    type: SourceType
    requires_api_key: bool
    requires_payment: bool
    status: str
    license: str
    rate_limit: str
    last_verified: str
    url: str = ""
    notes: str = ""
    enabled: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "type": self.type,
            "requires_api_key": self.requires_api_key,
            "requires_payment": self.requires_payment,
            "status": self.status,
            "license": self.license,
            "rate_limit": self.rate_limit,
            "last_verified": self.last_verified,
            "url": self.url,
            "notes": self.notes,
            "enabled": self.enabled,
        }


@dataclass
class ProviderResult:
    provider: str
    status: str
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    observed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

