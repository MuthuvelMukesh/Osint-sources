from __future__ import annotations

from pydantic import BaseModel, Field


class Entity(BaseModel):
    id: str
    type: str
    value: str
    confidence: float = Field(ge=0, le=1)
    sources: list[str]


class Relationship(BaseModel):
    id: str
    source: str
    target: str
    relationship: str
    confidence: str
    evidence: list[str]
    timestamp: str


class Evidence(BaseModel):
    id: str
    source: str
    url: str | None = None
    observed_at: str
    collector: str
    raw_result: dict
    normalized_result: dict
    hash: str | None = None
    confidence: str


class Investigation(BaseModel):
    id: str
    title: str
    target: str | None = None
    status: str
    created_at: str
    updated_at: str
    entities: list[str] = []
    evidence: list[str] = []


