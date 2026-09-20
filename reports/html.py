from __future__ import annotations

import html


def render_html(payload: dict) -> str:
    findings = "".join(f"<li>{html.escape(str(item))}</li>" for item in payload.get("key_findings", []))
    limitations = "".join(f"<li>{html.escape(str(item))}</li>" for item in payload.get("limitations", []))
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Intelligence Brief</title></head>
<body>
<h1>Intelligence Brief</h1>
<p>{html.escape(payload.get("summary", ""))}</p>
<h2>Key Findings</h2><ul>{findings}</ul>
<h2>Limitations</h2><ul>{limitations}</ul>
</body></html>"""

