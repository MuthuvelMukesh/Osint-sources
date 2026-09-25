from __future__ import annotations

import hashlib
import json
import secrets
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
    with get_connection() as conn:
        existing = conn.execute("SELECT evidence, confidence FROM relationships WHERE id = ?", (relationship_id,)).fetchone()
        if existing:
            try:
                prior_evidence = json.loads(existing["evidence"])
            except Exception:
                prior_evidence = []
            combined_evidence = list(dict.fromkeys(prior_evidence + evidence))
        else:
            combined_evidence = list(dict.fromkeys(evidence))

        payload = {
            "id": relationship_id,
            "source": source,
            "target": target,
            "relationship": relationship,
            "confidence": confidence,
            "evidence": combined_evidence,
            "timestamp": now,
        }
        conn.execute(
            """
            INSERT OR REPLACE INTO relationships (id, source, target, relationship, confidence, evidence, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (relationship_id, source, target, relationship, confidence, json.dumps(combined_evidence), now),
        )
        conn.commit()
    return payload


def get_relationship(rel_id: str) -> dict | None:
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM relationships WHERE id = ?", (rel_id,)).fetchone()
    if not row:
        return None
    item = dict(row)
    item["evidence"] = json.loads(item["evidence"])
    return item


def get_evidence_by_ids(evidence_ids: list[str]) -> list[dict]:
    if not evidence_ids:
        return []
    placeholders = ",".join("?" for _ in evidence_ids)
    with get_connection() as conn:
        rows = conn.execute(f"SELECT * FROM evidence WHERE id IN ({placeholders})", tuple(evidence_ids)).fetchall()
    output = []
    for row in rows:
        item = dict(row)
        item["raw_result"] = json.loads(item["raw_result"])
        item["normalized_result"] = json.loads(item["normalized_result"])
        output.append(item)
    return output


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


# --- API Key Management ---

def create_api_key(label: str = "default") -> tuple[str, dict]:
    raw_key = f"osint_{secrets.token_hex(24)}"
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
    key_id = stable_id("key", label, key_hash[:10], uuid4().hex[:6])
    now = utc_now()
    record = {
        "id": key_id,
        "key_hash": key_hash,
        "label": label,
        "created_at": now,
        "revoked": 0,
    }
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO api_keys (id, key_hash, label, created_at, revoked) VALUES (?, ?, ?, ?, ?)",
            (key_id, key_hash, label, now, 0),
        )
        conn.commit()
    return raw_key, record


def verify_api_key(raw_key: str) -> bool:
    if not raw_key or not raw_key.strip():
        return False
    key_hash = hashlib.sha256(raw_key.strip().encode()).hexdigest()
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id FROM api_keys WHERE key_hash = ? AND revoked = 0",
            (key_hash,),
        ).fetchone()
    return row is not None


def has_api_keys() -> bool:
    with get_connection() as conn:
        row = conn.execute("SELECT COUNT(*) as cnt FROM api_keys WHERE revoked = 0").fetchone()
    return bool(row and row["cnt"] > 0)


def list_api_keys() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute("SELECT id, label, created_at, revoked FROM api_keys ORDER BY created_at DESC").fetchall()
    return [dict(row) for row in rows]


def revoke_api_key(key_id: str) -> bool:
    with get_connection() as conn:
        cursor = conn.execute("UPDATE api_keys SET revoked = 1 WHERE id = ?", (key_id,))
        conn.commit()
    return cursor.rowcount > 0


# --- Investigation Linkage ---

def get_investigation(investigation_id: str) -> dict | None:
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM investigations WHERE id = ?", (investigation_id,)).fetchone()
        if not row:
            return None
        inv = dict(row)
        ent_rows = conn.execute("SELECT entity_id FROM investigation_entities WHERE investigation_id = ?", (investigation_id,)).fetchall()
        ev_rows = conn.execute("SELECT evidence_id FROM investigation_evidence WHERE investigation_id = ?", (investigation_id,)).fetchall()
        inv["entities"] = [r["entity_id"] for r in ent_rows]
        inv["evidence"] = [r["evidence_id"] for r in ev_rows]
        return inv


def get_investigation_diff(investigation_id: str, since_timestamp: str) -> dict:
    with get_connection() as conn:
        ev_rows = conn.execute(
            """
            SELECT ev.* FROM evidence ev
            INNER JOIN investigation_evidence ie ON ev.id = ie.evidence_id
            WHERE ie.investigation_id = ? AND (ie.added_at >= ? OR ev.observed_at >= ?)
            ORDER BY ie.added_at DESC
            """,
            (investigation_id, since_timestamp, since_timestamp),
        ).fetchall()

        ent_rows = conn.execute(
            """
            SELECT e.* FROM entities e
            INNER JOIN investigation_entities ie ON e.id = ie.entity_id
            WHERE ie.investigation_id = ? AND (ie.added_at >= ? OR e.created_at >= ?)
            ORDER BY ie.added_at DESC
            """,
            (investigation_id, since_timestamp, since_timestamp),
        ).fetchall()

        entity_ids = [r["id"] for r in ent_rows]
        rel_rows = []
        if entity_ids:
            placeholders = ",".join("?" for _ in entity_ids)
            rel_rows = conn.execute(
                f"""
                SELECT * FROM relationships
                WHERE (source IN ({placeholders}) OR target IN ({placeholders}))
                  AND timestamp >= ?
                ORDER BY timestamp DESC
                """,
                tuple(entity_ids) + tuple(entity_ids) + (since_timestamp,),
            ).fetchall()

    new_evidence = []
    for r in ev_rows:
        item = dict(r)
        item["raw_result"] = json.loads(item["raw_result"])
        item["normalized_result"] = json.loads(item["normalized_result"])
        new_evidence.append(item)

    new_entities = []
    for r in ent_rows:
        item = dict(r)
        item["sources"] = json.loads(item["sources"])
        new_entities.append(item)

    new_relationships = []
    for r in rel_rows:
        item = dict(r)
        item["evidence"] = json.loads(item["evidence"])
        new_relationships.append(item)

    return {
        "investigation_id": investigation_id,
        "since": since_timestamp,
        "diff_summary": {
            "new_evidence_count": len(new_evidence),
            "new_entities_count": len(new_entities),
            "new_relationships_count": len(new_relationships),
        },
        "new_evidence": new_evidence,
        "new_entities": new_entities,
        "new_relationships": new_relationships,
    }


def link_entity_to_investigation(investigation_id: str, entity_id: str) -> dict:
    now = utc_now()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO investigation_entities (investigation_id, entity_id, added_at)
            VALUES (?, ?, ?)
            """,
            (investigation_id, entity_id, now),
        )
        conn.commit()
    return {"investigation_id": investigation_id, "entity_id": entity_id, "added_at": now}


def link_evidence_to_investigation(investigation_id: str, evidence_id: str) -> dict:
    now = utc_now()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO investigation_evidence (investigation_id, evidence_id, added_at)
            VALUES (?, ?, ?)
            """,
            (investigation_id, evidence_id, now),
        )
        conn.commit()
    return {"investigation_id": investigation_id, "evidence_id": evidence_id, "added_at": now}


def get_investigation_entities(investigation_id: str) -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT e.* FROM entities e
            INNER JOIN investigation_entities ie ON e.id = ie.entity_id
            WHERE ie.investigation_id = ?
            ORDER BY ie.added_at DESC
            """,
            (investigation_id,),
        ).fetchall()
    output = []
    for row in rows:
        item = dict(row)
        item["sources"] = json.loads(item["sources"])
        output.append(item)
    return output


def get_investigation_evidence(investigation_id: str) -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT ev.* FROM evidence ev
            INNER JOIN investigation_evidence iev ON ev.id = iev.evidence_id
            WHERE iev.investigation_id = ?
            ORDER BY iev.added_at DESC
            """,
            (investigation_id,),
        ).fetchall()
    output = []
    for row in rows:
        item = dict(row)
        item["raw_result"] = json.loads(item["raw_result"])
        item["normalized_result"] = json.loads(item["normalized_result"])
        output.append(item)
    return output


