from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class EmailRequest(BaseModel):
    email: str


class DomainRequest(BaseModel):
    domain: str
    active: bool = False


class UsernameRequest(BaseModel):
    username: str


class IPRequest(BaseModel):
    ip: str
    skip_portscan: bool = True


class IndicatorRequest(BaseModel):
    value: str


class InvestigationRequest(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    target: str | None = None


class SourceToggleRequest(BaseModel):
    enabled: bool


class ReportRequest(BaseModel):
    investigation_id: str | None = None
    format: str = "json"


class KeyCreateRequest(BaseModel):
    label: str = Field(default="default", max_length=100)


class BatchJobItem(BaseModel):
    type: str = Field(..., description="Type of scan: domain, email, ip, username, threat, etc.")
    value: str = Field(..., description="Target indicator value")


class BatchRequest(BaseModel):
    jobs: list[BatchJobItem] = Field(..., min_length=1, max_length=100)


class APIEnvelope(BaseModel):
    status: str
    data: Any
    evidence: list[dict] = []
    errors: list[dict] = []


