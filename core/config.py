from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
from typing import Any


BASE_DIR = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Settings:
    app_name: str = "OSINT Intelligence Platform"
    version: str = "2.0.0"
    environment: str = os.getenv("APP_ENV", "local")
    database_path: Path = Path(os.getenv("OSINT_DB_PATH", BASE_DIR / "osint_platform.db"))
    request_timeout: float = float(os.getenv("OSINT_REQUEST_TIMEOUT", "10"))
    max_concurrency: int = int(os.getenv("OSINT_MAX_CONCURRENCY", "5"))
    active_recon_enabled: bool = os.getenv("OSINT_ENABLE_ACTIVE_RECON", "false").lower() == "true"
    user_agent: str = os.getenv("OSINT_USER_AGENT", "OSINT-Intelligence-Platform/2.0")
    cors_origins: tuple[str, ...] = tuple(
        origin.strip()
        for origin in os.getenv("OSINT_CORS_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000").split(",")
        if origin.strip()
    )


settings = Settings()


def load_legacy_config() -> dict[str, Any]:
    env_api_keys = {
        "haveibeenpwned": os.getenv("HIBP_API_KEY", ""),
        "shodan": os.getenv("SHODAN_API_KEY", ""),
        "virustotal": os.getenv("VIRUSTOTAL_API_KEY", ""),
        "otx": os.getenv("OTX_API_KEY", ""),
    }
    config_path = BASE_DIR / "config.json"
    if not config_path.exists():
        return {
            "api_keys": {key: value for key, value in env_api_keys.items() if value},
            "settings": {
                "user_agent": settings.user_agent,
                "timeout": settings.request_timeout,
            },
        }
    try:
        loaded = json.loads(config_path.read_text(encoding="utf-8"))
        loaded.setdefault("api_keys", {})
        for key, value in env_api_keys.items():
            if value and not loaded["api_keys"].get(key):
                loaded["api_keys"][key] = value
        loaded.setdefault("settings", {})
        loaded["settings"].setdefault("user_agent", settings.user_agent)
        return loaded
    except json.JSONDecodeError:
        return {"api_keys": {key: value for key, value in env_api_keys.items() if value}, "settings": {"user_agent": settings.user_agent}}
