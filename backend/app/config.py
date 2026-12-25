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
    # Public frontend base URL, used only to build links in outgoing email.
    app_base_url: str = "http://localhost:5173"
    # Nova AI (OpenAI-compatible). Empty AI_API_KEY = honest rule-based
    # fallback; the assistant never claims to be AI without a real reply.
    ai_provider: str = ""
    ai_api_key: str = ""
    ai_model: str = "gpt-4o-mini"
    ai_base_url: str = "https://api.openai.com/v1"
    ai_timeout_seconds: float = Field(default=15.0, ge=1, le=60)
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
