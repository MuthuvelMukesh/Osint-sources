from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import uvicorn

from api.osint import router as osint_router
from api.osint import scan_domain as v1_scan_domain
from api.osint import scan_email as v1_scan_email
from api.osint import scan_ip as v1_scan_ip
from api.osint import scan_social as v1_scan_social
from api.osint import search_username as v1_search_username
from api.platform import router as platform_router
from api.schemas import DomainRequest, EmailRequest, IPRequest, UsernameRequest
from core.config import BASE_DIR, settings
from core.rate_limit import limiter
from database.repositories import bootstrap, has_api_keys, verify_api_key


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        description="Free-source OSINT and global intelligence platform",
        version=settings.version,
    )

    cors_origins = list(settings.cors_origins)
    allow_credentials = "*" not in cors_origins

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=allow_credentials,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_and_rate_limit_middleware(request: Request, call_next):
        path = request.url.path

        # 1. Rate limiting on all /api/v1/* routes
        if path.startswith("/api/v1"):
            forwarded = request.headers.get("x-forwarded-for")
            if forwarded:
                client_ip = forwarded.split(",")[0].strip()
            elif request.client and request.client.host:
                client_ip = request.client.host
            else:
                client_ip = "127.0.0.1"

            if not limiter.allow(client_ip):
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Try again later."},
                    headers={"Retry-After": str(limiter.window_seconds)},
                )

        # 2. API key auth on /api/v1/* write/scan routes
        if path.startswith("/api/v1") and request.method in ("POST", "PATCH", "PUT", "DELETE"):
            # Allow key bootstrap when no keys exist yet
            if path == "/api/v1/keys" and not has_api_keys():
                return await call_next(request)

            if has_api_keys():
                api_key = request.headers.get("x-api-key")
                if not api_key or not verify_api_key(api_key):
                    return JSONResponse(
                        status_code=401,
                        content={"detail": "Valid X-API-Key header required"},
                    )

        return await call_next(request)

    bootstrap()

    app.include_router(osint_router)
    app.include_router(platform_router)

    @app.get("/", response_class=HTMLResponse)
    async def read_root() -> str:
        return (BASE_DIR / "static" / "index.html").read_text(encoding="utf-8")

    @app.get("/settings/sources", response_class=HTMLResponse)
    async def source_settings() -> str:
        return (BASE_DIR / "static" / "index.html").read_text(encoding="utf-8")

    @app.get("/health")
    async def root_health() -> dict:
        return {
            "status": "healthy",
            "version": settings.version,
            "api_keys_required": False,
        }

    @app.get("/api/health")
    async def legacy_health() -> dict:
        return {
            "status": "healthy",
            "version": settings.version,
            "compatibility": "legacy /api routes enabled",
        }

    @app.post("/api/email")
    async def legacy_email(request: EmailRequest) -> dict:
        response = await v1_scan_email(request)
        return response["data"]

    @app.post("/api/domain")
    async def legacy_domain(request: DomainRequest) -> dict:
        response = await v1_scan_domain(request)
        return response["data"]

    @app.post("/api/username")
    async def legacy_username(request: UsernameRequest) -> dict:
        response = await v1_search_username(request)
        return response["data"]

    @app.post("/api/ip")
    async def legacy_ip(request: IPRequest) -> dict:
        response = await v1_scan_ip(request)
        return response["data"]

    @app.post("/api/social")
    async def legacy_social(request: UsernameRequest) -> dict:
        response = await v1_scan_social(request)
        return response["data"]

    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
    return app


app = create_app()


if __name__ == "__main__":
    import os

    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("app:app", host="0.0.0.0", port=port, reload=False)
