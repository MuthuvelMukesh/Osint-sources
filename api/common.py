from __future__ import annotations

from fastapi import HTTPException

from core.exceptions import ActiveReconDisabled, ValidationError


def envelope(data, evidence: list[dict] | None = None, errors: list[dict] | None = None, status: str = "success") -> dict:
    return {
        "status": status,
        "data": data,
        "evidence": evidence or [],
        "errors": errors or [],
    }


def raise_http(exc: Exception) -> None:
    if isinstance(exc, ValidationError):
        raise HTTPException(status_code=422, detail=str(exc))
    if isinstance(exc, ActiveReconDisabled):
        raise HTTPException(status_code=403, detail=str(exc))
    raise HTTPException(status_code=500, detail=str(exc))

