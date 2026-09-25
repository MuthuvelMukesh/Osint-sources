from __future__ import annotations

import json
import os
import re
from typing import Any
import httpx

from core.config import settings


CITATION_RE = re.compile(r"\[(evidence_[a-zA-Z0-9_-]+)\]")


class OllamaNotConfigured(Exception):
    pass


class OllamaServiceUnavailable(Exception):
    pass


def get_ollama_config() -> tuple[str, str]:
    url = os.getenv("OSINT_OLLAMA_URL", "").strip().rstrip("/")
    model = os.getenv("OSINT_OLLAMA_MODEL", "llama3.2").strip()
    return url, model


def evidence_grounded_summary(evidence: list[dict], entities: list[dict], relationships: list[dict]) -> dict:
    return {
        "summary": "This brief summarizes only stored evidence, entities, and relationships. No facts are inferred without source records.",
        "key_findings": [
            f"{len(entities)} entities recorded",
            f"{len(relationships)} relationships recorded",
            f"{len(evidence)} evidence records preserved",
        ],
        "limitations": [
            "Live third-party feeds may be unavailable or rate limited.",
            "Username matches are potential correlations, not identity proof.",
            "Active reconnaissance is disabled unless explicitly enabled.",
        ],
        "evidence_ids": [item["id"] for item in evidence[:20]],
    }


async def generate_grounded_summary(
    investigation: dict[str, Any],
    evidence_records: list[dict[str, Any]],
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    ollama_url, model = get_ollama_config()
    if not ollama_url:
        raise OllamaNotConfigured(
            "Local LLM service is not configured. Ollama is optional. "
            "To enable AI summaries, install Ollama and set OSINT_OLLAMA_URL (e.g. http://localhost:11434)."
        )

    if not evidence_records:
        return {
            "investigation_id": investigation.get("id"),
            "model": model,
            "summary": "No evidence records are linked to this investigation yet. Run collectors to gather evidence before summarizing.",
            "cited_evidence_ids": [],
            "available_evidence_count": 0,
        }

    formatted_evidence = []
    for ev in evidence_records:
        formatted_evidence.append(
            f"Evidence ID: [{ev['id']}]\n"
            f"Source: {ev.get('source')}\n"
            f"Confidence: {ev.get('confidence')}\n"
            f"Observed At: {ev.get('observed_at')}\n"
            f"Normalized Result: {json.dumps(ev.get('normalized_result', {}), default=str)}\n"
        )

    evidence_text = "\n---\n".join(formatted_evidence)

    prompt = (
        "You are an objective OSINT intelligence analyst assistant.\n"
        "Your task is to summarize ONLY the verifiable facts provided below in the EVIDENCE RECORDS.\n"
        "CRITICAL RULES:\n"
        "1. DO NOT extrapolate, assume, or invent ANY facts, indicators, or claims outside the evidence provided.\n"
        "2. Every statement or factual claim in your summary MUST include an inline citation to the supporting evidence ID in square brackets, for example: [evidence_xxx].\n"
        "3. Only reference facts that are directly stated in the evidence records.\n\n"
        f"INVESTIGATION CONTEXT:\n"
        f"ID: {investigation.get('id')}\n"
        f"Title: {investigation.get('title')}\n"
        f"Target: {investigation.get('target')}\n\n"
        f"EVIDENCE RECORDS:\n{evidence_text}\n\n"
        "Provide a grounded, professional intelligence brief with strict inline evidence citations:"
    )

    request_payload = {
        "model": model,
        "prompt": prompt,
        "stream": False,
    }

    api_endpoint = f"{ollama_url}/api/generate"
    try:
        if client is not None:
            resp = await client.post(api_endpoint, json=request_payload, timeout=settings.request_timeout)
        else:
            async with httpx.AsyncClient(timeout=settings.request_timeout) as http_client:
                resp = await http_client.post(api_endpoint, json=request_payload)

        if resp.status_code != 200:
            raise OllamaServiceUnavailable(f"Ollama returned HTTP {resp.status_code}: {resp.text}")

        res_json = resp.json()
        raw_summary = res_json.get("response", "").strip()

    except (httpx.ConnectError, httpx.TimeoutException, OSError) as exc:
        raise OllamaServiceUnavailable(
            f"Ollama service at {ollama_url} is unreachable ({str(exc)}). Ensure the Ollama daemon is running."
        ) from exc

    cited_ids = list(set(CITATION_RE.findall(raw_summary)))

    return {
        "investigation_id": investigation.get("id"),
        "model": model,
        "summary": raw_summary,
        "cited_evidence_ids": cited_ids,
        "available_evidence_count": len(evidence_records),
    }
