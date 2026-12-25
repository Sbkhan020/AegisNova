from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Substrings that mark a secret as a placeholder rather than a real random value.
_PLACEHOLDER_MARKERS = (
    "changeme",
    "change-me",
    "replace-with",
    "your-secret",
    "dev-secret",
    "placeholder",
    "example-secret",
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "AegisNova"
    # Literal, not free-form: a typo such as ENVIRONMENT=prod must fail loudly
    # at startup instead of silently re-enabling /docs and dropping host checks.
    environment: Literal["development", "production"] = "development"
    secret_key: str = Field(min_length=32)
    database_url: str = "sqlite:///./aegisnova.db"
    cors_origins: str = "http://localhost:5173"
    allowed_hosts: str = "localhost,127.0.0.1"
    access_token_minutes: int = Field(default=30, ge=1, le=1440)
    max_upload_bytes: int = Field(default=5 * 1024 * 1024, ge=1024)
    bootstrap_admin_email: str = ""
    # Empty = in-memory rate-limit storage (single process, development only).
    # Set e.g. redis://localhost:6379/0 for shared limits across workers.
    redis_url: str = ""
    rate_limit_enabled: bool = True

    @property
    def origins(self) -> list[str]:
        return [x.strip() for x in self.cors_origins.split(",") if x.strip()]

    @property
    def hosts(self) -> list[str]:
        return [x.strip() for x in self.allowed_hosts.split(",") if x.strip()]

    @model_validator(mode="after")
    def _production_guards(self) -> "Settings":
        if self.environment == "production":
            lowered = self.secret_key.lower()
            if any(marker in lowered for marker in _PLACEHOLDER_MARKERS) or len(set(self.secret_key)) < 12:
                raise ValueError(
                    "SECRET_KEY looks like a placeholder or is too weak for production; "
                    "use 32+ random bytes (e.g. python -c \"import secrets; print(secrets.token_urlsafe(48))\")"
                )
            if "*" in self.origins:
                raise ValueError("Wildcard CORS origin (*) is not allowed in production")
            if not self.hosts or "*" in self.hosts:
                raise ValueError("ALLOWED_HOSTS must list explicit hostnames in production")
            if self.database_url.startswith("sqlite"):
                raise ValueError(
                    "SQLite is not supported in production; set DATABASE_URL to PostgreSQL "
                    "(e.g. postgresql+psycopg://user:pass@host/dbname)"
                )
        return self


settings = Settings()
