from __future__ import annotations


def render_pdf_placeholder(payload: dict) -> bytes:
    text = "Intelligence Brief\n\n" + payload.get("summary", "")
    return text.encode("utf-8")

