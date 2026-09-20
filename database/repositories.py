from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from .database import get_connection, init_db


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_id(prefix: str, *parts: Any) -> str:
    digest = hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:16]
    return f"{prefix}_{digest}"


def bootstrap() -> None:
    init_db()


def create_investigation(title: str, target: str | None = None) -> dict:
    now = utc_now()
    investigation_id = f"CASE-{now[:4]}-{uuid4().hex[:8].upper()}"
    row = {
        "id": investigation_id,
        "title": title,
        "target": target,
        "status": "ACTIVE",
        "created_at": now,
        "updated_at": now,
    }
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO investigations (id, title, target, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (row["id"], row["title"], row["target"], row["status"], row["created_at"], row["updated_at"]),
        )
        conn.commit()
    return row


def list_investigations() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM investigations ORDER BY created_at DESC").fetchall()
    return [dict(row) for row in rows]


def upsert_entity(entity_type: str, value: str, confidence: float, sources: list[str]) -> dict:
    now = utc_now()
    entity_id = stable_id("entity", entity_type, value)
    payload = {
        "id": entity_id,
        "type": entity_type,
        "value": value,
        "confidence": confidence,
        "sources": sources,
        "created_at": now,
    }
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO entities (id, type, value, confidence, sources, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(type, value) DO UPDATE SET confidence=excluded.confidence, sources=excluded.sources
            """,
            (entity_id, entity_type, value, confidence, json.dumps(sources), now),
        )
        conn.commit()
    return payload


def list_entities() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM entities ORDER BY created_at DESC").fetchall()
    output = []
    for row in rows:
        item = dict(row)
        item["sources"] = json.loads(item["sources"])
        output.append(item)
    return output


def add_relationship(source: str, target: str, relationship: str, confidence: str, evidence: list[str]) -> dict:
    now = utc_now()
    relationship_id = stable_id("rel", source, target, relationship)
    payload = {
        "id": relationship_id,
        "source": source,
        "target": target,
        "relationship": relationship,
        "confidence": confidence,
        "evidence": evidence,
        "timestamp": now,
    }
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO relationships (id, source, target, relationship, confidence, evidence, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (relationship_id, source, target, relationship, confidence, json.dumps(evidence), now),
        )
        conn.commit()
    return payload


def list_relationships() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM relationships ORDER BY timestamp DESC").fetchall()
    output = []
    for row in rows:
        item = dict(row)
        item["evidence"] = json.loads(item["evidence"])
        output.append(item)
    return output


def add_evidence(source: str, collector: str, raw_result: dict, normalized_result: dict, confidence: str, url: str | None = None) -> dict:
    observed_at = utc_now()
    evidence_hash = hashlib.sha256(json.dumps(normalized_result, sort_keys=True, default=str).encode()).hexdigest()
    evidence_id = stable_id("evidence", source, collector, evidence_hash)
    payload = {
        "id": evidence_id,
        "source": source,
        "url": url,
        "observed_at": observed_at,
        "collector": collector,
        "raw_result": raw_result,
        "normalized_result": normalized_result,
        "hash": evidence_hash,
        "confidence": confidence,
    }
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO evidence (id, source, url, observed_at, collector, raw_result, normalized_result, hash, confidence)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                evidence_id,
                source,
                url,
                observed_at,
                collector,
                json.dumps(raw_result, default=str),
                json.dumps(normalized_result, default=str),
                evidence_hash,
                confidence,
            ),
        )
        conn.commit()
    return payload


def list_evidence() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM evidence ORDER BY observed_at DESC LIMIT 200").fetchall()
    output = []
    for row in rows:
        item = dict(row)
        item["raw_result"] = json.loads(item["raw_result"])
        item["normalized_result"] = json.loads(item["normalized_result"])
        output.append(item)
    return output


def save_event(event: dict) -> dict:
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO events
            (id, title, category, location, latitude, longitude, timestamp, source, url, entities, confidence, related_events, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event["id"],
                event["title"],
                event["category"],
                event.get("location"),
                event.get("latitude"),
                event.get("longitude"),
                event["timestamp"],
                event["source"],
                event.get("url"),
                json.dumps(event.get("entities", [])),
                event.get("confidence", "UNVERIFIED"),
                json.dumps(event.get("related_events", [])),
                event.get("status", "Reported"),
            ),
        )
        conn.commit()
    return event


def list_events() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM events ORDER BY timestamp DESC").fetchall()
    output = []
    for row in rows:
        item = dict(row)
        item["entities"] = json.loads(item["entities"])
        item["related_events"] = json.loads(item["related_events"])
        output.append(item)
    return output

