# OSINT Intelligence Platform

A free-source OSINT and global intelligence platform built from the original OSINT Sources toolkit. The application now combines the existing email, domain, username, IP, social, and metadata tools with a FastAPI `/api/v1` platform layer, SQLite persistence, evidence provenance, entity correlation, source registry, timeline, reports, and a dark intelligence-console dashboard.

The platform starts with no API keys. Optional/freemium services are never required for core operation.

## Architecture

```text
app.py                 FastAPI app, static UI, legacy route compatibility
api/                   Versioned API routers and schemas
core/                  Config, validation, logging, rate limiting, exceptions
integrations/          Free/open/optional source registry
database/              SQLite schema and repositories
correlation/           Entity, relationship, confidence, event correlation
intelligence/          Event feed, timeline, summaries, risk placeholders
reports/               JSON, HTML, CSV, PDF-placeholder renderers
tools/                 Preserved original OSINT tools
static/                Intelligence dashboard UI
tests/                 Unit and API tests
```

## Implemented Features

- Professional dashboard with global search, command palette, source registry, event feed, map panel, graph panel, cases, and reports.
- Legacy endpoints preserved: `/api/email`, `/api/domain`, `/api/username`, `/api/ip`, `/api/social`.
- Versioned API endpoints under `/api/v1`.
- SQLite tables for investigations, entities, relationships, evidence, sources, observations, events, timeline events, reports, and source health.
- Evidence records preserve source, collector, timestamp, raw result, normalized result, hash, and confidence.
- Passive-by-default OSINT with active port scanning/subdomain probing blocked unless `OSINT_ENABLE_ACTIVE_RECON=true`.
- File metadata API with hashes and preserved CLI metadata extractor.
- Phone metadata using `phonenumbers`.
- Safe dork query generation without search-engine bypass.
- Source registry classifies free, public, open-source, local, community, and optional API sources.

## Free Integration Registry

| Integration | Category | Free | API Key | Local | Status |
| --- | --- | --- | --- | --- | --- |
| DNS Resolver | Domain | Yes | No | No | Active |
| WHOIS | Domain | Public data | No | No | Active |
| GitHub Public API | Social | Yes, rate limited | No | No | Active |
| Reddit Public Profile | Social | Public data | No | No | Active |
| ip-api.com | IP | Yes, limited | No | No | Active |
| Leaflet | Map UI | Open source | No | Browser/CDN | Active |
| Cytoscape.js | Graph UI | Open source | No | Browser/CDN | Active |
| crt.sh | Domain | Public data | No | No | Active |
| Wayback Machine | Archive | Public data | No | No | Active |
| Common Crawl | Archive | Public data | No | No | Planned |
| URLhaus | Threat intel | Community feed | No | No | Active |
| ThreatFox | Threat intel | Community feed | No | No | Active |
| MalwareBazaar | Threat intel | Community feed | No | No | Active |
| Feodo Tracker | Threat intel | Community feed | No | No | Active |
| USGS Earthquake Feed | Events | Public data | No | No | Active |
| GDELT | News | Public data | No | No | Active |
| ReliefWeb | Events | Free API | No | No | Active |
| Sherlock | Username | Open source | No | Optional | Optional |
| Maigret | Username | Open source | No | Optional | Optional |
| Holehe | Email | Open source | No | Optional | Optional |
| AlienVault OTX | Threat intel | Free API | Yes | No | Unsupported (No Free Tier) |
| Shodan | IP | Paid/Freemium | Yes | No | Unsupported (No Free Tier) |
| VirusTotal | Threat intel | Paid/Freemium | Yes | No | Unsupported (No Free Tier) |
| AbuseIPDB | Threat intel | Paid/Freemium | Yes | No | Unsupported (No Free Tier) |

## API Endpoints

- `GET /health`
- `GET /api/health`
- `POST /api/v1/keys`
- `GET /api/v1/keys`
- `POST /api/v1/email`
- `POST /api/v1/domain`
- `POST /api/v1/ip`
- `POST /api/v1/username`
- `POST /api/v1/social`
- `POST /api/v1/phone`
- `POST /api/v1/url`
- `POST /api/v1/file`
- `POST /api/v1/threat`
- `POST /api/v1/dorks`
- `POST /api/v1/wayback`
- `POST /api/v1/gdelt`
- `POST /api/v1/events/refresh`
- `GET /api/v1/news`
- `GET /api/v1/events`
- `GET /api/v1/events/correlated`
- `GET /api/v1/entities`
- `POST /api/v1/entities`
- `GET /api/v1/graph`
- `GET /api/v1/relationships/{id}/explain`
- `GET /api/v1/timeline`
- `GET /api/v1/evidence`
- `POST /api/v1/batch`
- `GET /api/v1/batch/{job_id}`
- `GET /api/v1/investigations`
- `POST /api/v1/investigations`
- `GET /api/v1/investigations/{id}/export`
- `GET /api/v1/investigations/{id}/diff`
- `GET /api/v1/investigations/{id}/stream`
- `POST /api/v1/investigations/{id}/summarize`
- `POST /api/v1/reports`
- `GET /api/v1/sources`
- `PATCH /api/v1/sources/{name}`
- `GET /api/v1/source-health`

Interactive API docs are available at `/docs`.

## Local Setup

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open `http://localhost:8000`.

The app uses SQLite by default and creates `osint_platform.db` automatically.

## Docker

```bash
docker build -t osint-platform .
docker run -p 8000:8000 osint-platform
```

Or:

```bash
docker compose up --build
```

## Environment Variables

See `.env.example`.

Important defaults:

- `PORT=8000`
- `OSINT_ENABLE_ACTIVE_RECON=false`
- `OSINT_DB_PATH=osint_platform.db`
- API keys are optional and blank by default.

## Security Model

- Input validation for email, domain, IP, username, URL, and hashes.
- SSRF guard for URL targets.
- Active reconnaissance disabled by default.
- Subprocess-style local tools are registry entries only until installed and wired with safe argument lists and timeouts.
- No API keys are committed.
- One failed provider is represented as an error result instead of breaking the full investigation.
- Results distinguish confirmed, high, medium, low, unverified, and conflicting confidence.

## Legal Use

This platform is intended for authorized security research, defensive security, journalism, academic research, and legitimate OSINT investigations. Users are responsible for complying with applicable laws, terms of service, privacy requirements, and authorization boundaries.

## Testing

```bash
pytest
```

Tests avoid live third-party dependencies and cover validation, confidence, source registry status, health, source API, active recon blocking, and dork generation.

## Roadmap

- [x] Live passive crt.sh, Wayback, URLhaus, ThreatFox, MalwareBazaar, Feodo Tracker, USGS, GDELT, and ReliefWeb keyless collectors.
- [x] Server-Sent Events (SSE) live streaming for investigations (`GET /api/v1/investigations/{id}/stream`).
- [x] Evidence-graph explainability (`GET /api/v1/relationships/{id}/explain`) with interactive Cytoscape side drawer.
- [x] Weakest-link confidence propagation and contradiction detection across evidence records.
- [x] Standalone installable Python Client SDK (`sdk/`).
- [x] Defensible evidence export with canonical SHA-256 hash manifest and chain-of-custody metadata.
- [x] Ollama-backed evidence-grounded analyst case summaries with strict inline citations.
- [ ] Safe subprocess wrappers for Sherlock, Maigret, WhatsMyName, Holehe, Amass, Subfinder, theHarvester, and PhoneInfoga when installed locally.
- [ ] Additional passive feeds: RDAP, Common Crawl.
- [ ] Full PDF rendering and richer investigation report templates.
