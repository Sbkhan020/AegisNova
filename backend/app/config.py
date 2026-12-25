import re
import urllib.parse
from typing import Literal

from pydantic import Field, field_validator, model_validator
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
    # Absolute lifetime of a refresh-token family (rotation does not extend
    # it); after this the user must sign in again, MFA included.
    refresh_token_days: int = Field(default=30, ge=1, le=90)
    max_upload_bytes: int = Field(default=5 * 1024 * 1024, ge=1024)
    bootstrap_admin_email: str = ""
    # Empty = in-memory rate-limit storage (single process, development only).
    # Set e.g. redis://localhost:6379/0 for shared limits across workers.
    redis_url: str = ""
    rate_limit_enabled: bool = True
    # Public frontend base URL, used only to build links in outgoing email.
    app_base_url: str = "http://localhost:5173"
    # Nova AI (OpenAI-compatible). Empty AI_API_KEY = honest rule-based
    # fallback; the assistant never claims to be AI without a real reply.
    ai_provider: str = ""
    ai_api_key: str = ""
    ai_model: str = "gpt-4o-mini"
    ai_base_url: str = "https://api.openai.com/v1"
    ai_timeout_seconds: float = Field(default=15.0, ge=1, le=60)
    # Cost/abuse caps for the optional provider. The daily limit is per user
    # (UTC day, DB-backed, counts attempts); 0 disables provider calls and
    # the honest rule-based fallback answers instead.
    ai_max_tokens: int = Field(default=600, ge=16, le=4000)
    ai_daily_request_limit: int = Field(default=50, ge=0, le=10000)
    ai_max_input_chars: int = Field(default=6000, ge=500, le=50000)
    threat_intel_timeout_seconds: float = Field(default=8.0, ge=1, le=30)
    # SMTP for password-reset / email-verification mail. Empty host = no mail
    # is sent (development responses carry a dev-only token instead).
    smtp_host: str = ""
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    # Only enforced when explicitly turned on, so existing accounts and
    # deployments without SMTP are not locked out by an upgrade.
    require_email_verification: bool = False
    # Threat-intel providers; empty key = that provider reports unavailable.
    virustotal_api_key: str = ""
    urlhaus_auth_key: str = ""
    phishtank_api_key: str = ""

    @field_validator("database_url", mode="before")
    @classmethod
    def _normalize_database_url(cls, value: object) -> object:
        """Accept the URLs managed Postgres providers hand out.

        ``postgres://``/``postgresql://`` would otherwise make SQLAlchemy pick
        the psycopg2 dialect, which is not installed (requirements ship
        psycopg 3), so rewrite them to the explicit driver form. An explicit
        ``postgresql+<driver>://`` is left untouched."""
        if isinstance(value, str):
            stripped = value.strip()
            for prefix in ("postgres://", "postgresql://"):
                if stripped.startswith(prefix):
                    return "postgresql+psycopg://" + stripped[len(prefix):]
            return stripped
        return value

    @field_validator("redis_url", mode="before")
    @classmethod
    def _validate_redis_url(cls, value: object) -> object:
        if isinstance(value, str):
            stripped = value.strip()
            if stripped and not stripped.startswith(("redis://", "rediss://", "unix://")):
                raise ValueError(
                    "REDIS_URL must start with redis://, rediss:// or unix:// "
                    "(or be empty for in-memory rate limiting)")
            return stripped
        return value

    @property
    def rate_limit_storage(self) -> str:
        """Honest label for admin health: shared Redis vs per-process memory."""
        return "redis" if self.redis_url else "memory"

    @property
    def ai_configured(self) -> bool:
        return bool(self.ai_api_key.strip() and self.ai_model.strip() and self.ai_base_url.strip())

    @property
    def smtp_configured(self) -> bool:
        return bool(self.smtp_host.strip() and (self.smtp_from.strip() or self.smtp_user.strip()))

    @property
    def provider_status(self) -> dict[str, bool]:
        """Configured booleans only — never expose key material."""
        return {
            "ai": self.ai_configured,
            "smtp": self.smtp_configured,
            "virustotal": bool(self.virustotal_api_key.strip()),
            "urlhaus": bool(self.urlhaus_auth_key.strip()),
            "phishtank": bool(self.phishtank_api_key.strip()),
        }

    @property
    def origins(self) -> list[str]:
        return [x.strip() for x in self.cors_origins.split(",") if x.strip()]

    @property
    def hosts(self) -> list[str]:
        return [x.strip() for x in self.allowed_hosts.split(",") if x.strip()]

    @model_validator(mode="after")
    def _validate_ai_provider(self) -> "Settings":
        """Backend-only provider config must be safe before a key is ever sent.

        HTTPS is required so the API key/message cannot travel in clear text;
        plain HTTP is allowed only for a loopback model server. Credentials,
        query strings and fragments in the base URL are rejected (they would
        leak into logs / be forwarded unpredictably)."""
        base = self.ai_base_url.strip()
        if base:
            parts = urllib.parse.urlsplit(base)
            loopback = parts.hostname in {"localhost", "127.0.0.1", "::1"}
            if parts.scheme not in {"https", "http"} or not parts.hostname:
                raise ValueError("AI_BASE_URL must be a valid http(s) URL")
            if parts.scheme == "http" and not loopback:
                raise ValueError(
                    "AI_BASE_URL must use HTTPS (plain HTTP is allowed only for "
                    "a loopback model server)")
            if parts.username or parts.password or parts.query or parts.fragment:
                raise ValueError("AI_BASE_URL must not contain credentials, query or fragment")
            try:
                _ = parts.port
            except ValueError:
                raise ValueError("AI_BASE_URL has an invalid port") from None
        if self.ai_api_key.strip():
            if not base or not self.ai_model.strip():
                raise ValueError("AI_MODEL and AI_BASE_URL are required when AI_API_KEY is set")
            if len(self.ai_model.strip()) > 128 or re.search(r"[\s\x00-\x1f\x7f]", self.ai_model):
                raise ValueError("AI_MODEL must be a single model name of at most 128 characters")
            if len(self.ai_provider.strip()) > 64 or re.search(r"[\x00-\x1f\x7f]", self.ai_provider):
                raise ValueError("AI_PROVIDER must be a short label of at most 64 characters")
        return self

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
