from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(str(REPO_ROOT / ".env"), str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_env: Literal["development", "production", "test"] = "development"
    jwt_secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = Field(default=480, ge=5, le=1440)

    cookie_secure: bool = False
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    database_url: str = f"sqlite:///{(BACKEND_DIR / 'data' / 'triage.sqlite').as_posix()}"

    # Demo RBAC credentials loaded from env; override in production deployments.
    demo_analyst_username: str = "analyst"
    demo_analyst_password: str = "analyst-demo-pass-change-me"
    demo_admin_username: str = "lead"
    demo_admin_password: str = "lead-demo-pass-change-me"

    max_upload_mb: int = Field(default=50, ge=1, le=200)

    rate_limit_default: str = "120/minute"
    rate_limit_login: str = "10/minute"
    rate_limit_upload: str = "5/minute"
    rate_limit_rescore: str = "30/minute"

    enable_ai_brief: bool = False
    ai_brief_daily_cap: int = Field(default=20, ge=1, le=200)
    ai_brief_max_tokens: int = Field(default=350, ge=64, le=1000)

    # Optional override to keep one-click demo buttons usable for public hackathon judging
    # even when APP_ENV=production (API docs & verbose errors remain disabled).
    enable_demo_login: bool | None = None

    @field_validator("jwt_secret_key")
    @classmethod
    def validate_secret_length(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped or stripped.startswith("REPLACE_WITH_"):
            return secrets.token_urlsafe(48)
        if len(stripped) < 24:
            raise ValueError("JWT_SECRET_KEY must be at least 24 characters.")
        return stripped

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def demo_login_allowed(self) -> bool:
        if self.enable_demo_login is not None:
            return self.enable_demo_login
        return not self.is_production

    @property
    def cors_origins(self) -> list[str]:
        origins = [item.strip() for item in self.allowed_origins.split(",") if item.strip()]
        # Never allow wildcard origin when credentials are enabled.
        return [o for o in origins if o != "*"]

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024


@lru_cache
def get_settings() -> Settings:
    return Settings()
