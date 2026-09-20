# Architecture Notes

## Migration Approach

The original repository exposed independent FastAPI endpoints backed by CLI-style tools in `tools/`. The refactor keeps those tools and legacy routes intact while adding a platform layer around them.

## Layers

- `api/`: Versioned routes returning consistent envelopes with `status`, `data`, `evidence`, and `errors`.
- `core/`: Configuration, validation, SSRF protection, logging, and rate limiting.
- `integrations/`: Source registry with free/open/public/optional classification.
- `database/`: SQLite schema and repositories. PostgreSQL can be added later by replacing repository internals.
- `correlation/`: Entity creation, relationship creation, confidence levels, and simple event grouping.
- `intelligence/`: Event/timeline/summary helpers. Live feed collectors should be added here or in `collectors/`.
- `reports/`: Export renderers.
- `static/`: Browser dashboard.

## Compatibility

Legacy routes remain available:

- `/api/email`
- `/api/domain`
- `/api/username`
- `/api/ip`
- `/api/social`

They call the new `/api/v1` handlers and return the old raw payload shape.

## Safety Defaults

- No API keys required for startup.
- Active recon disabled unless `OSINT_ENABLE_ACTIVE_RECON=true`.
- URL collectors validate public HTTP(S) targets and block private IP literals.
- Optional/freemium services are registry entries, not core dependencies.
- Evidence provenance is stored for scan results.
