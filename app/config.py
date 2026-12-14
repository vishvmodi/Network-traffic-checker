"""Settings, read from environment variables (prefix TA_) or a local .env file."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TA_", env_file=".env", extra="ignore")

    # Database. Render hands out "postgresql://..." URLs; the validator below adapts them.
    database_url: str = "postgresql+psycopg://postgres@127.0.0.1:5432/trafficdb"

    # Uploads
    upload_dir: Path = Path(tempfile.gettempdir()) / "traffic-analyzer-uploads"
    max_upload_bytes: int = 25 * 1024 * 1024

    # Sandboxed analysis worker
    analysis_timeout_seconds: float = 30
    analysis_memory_mb: int = 1024
    max_concurrent_analyses: int = 2
    busy_wait_seconds: float = 5

    # Anonymous session cookie (secure by default; set TA_COOKIE_SECURE=false for plain-http dev)
    cookie_secure: bool = True
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    cookie_max_age_days: int = 30

    # Data retention and quotas
    retention_days: int = 7
    max_analyses_per_owner: int = 50

    # Rate limits (per client IP, per process)
    upload_rate_limit: int = 10
    upload_rate_window_seconds: int = 60
    api_rate_limit: int = 120
    api_rate_window_seconds: int = 60

    # Comma-separated list of allowed browser origins (leave empty when using a same-origin proxy)
    cors_origins: str = ""
    enable_docs: bool = True

    @field_validator("database_url")
    @classmethod
    def _use_psycopg_driver(cls, value: str) -> str:
        for prefix in ("postgres://", "postgresql://"):
            if value.startswith(prefix):
                return "postgresql+psycopg://" + value[len(prefix):]
        return value

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]
