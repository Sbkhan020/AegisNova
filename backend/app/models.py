from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(80))
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(10), default="user")
    # Account lifecycle: disabled accounts cannot log in and their existing
    # tokens stop working (enforced in current_user).
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default="1")
    # Bumped on logout / admin disable / role change to revoke issued JWTs.
    token_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Email verification: only enforced at login when
    # REQUIRE_EMAIL_VERIFICATION=true. Legacy rows added by the lightweight
    # migration default to verified so an upgrade cannot lock anyone out.
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    # TOTP MFA. mfa_pending_secret holds a setup secret until the user proves
    # possession with a valid code; only then is it promoted to mfa_secret.
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    mfa_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mfa_pending_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # JSON list of SHA-256 hashes of single-use recovery codes (never plaintext).
    mfa_recovery_hashes: Mapped[str] = mapped_column(Text, default="[]", server_default="'[]'")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    scans: Mapped[list["Scan"]] = relationship(back_populates="owner", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        Index("ix_scans_user_created", "user_id", "created_at"),
        Index("ix_scans_user_risk", "user_id", "risk"),
        Index("ix_scans_user_type", "user_id", "scan_type"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    scan_type: Mapped[str] = mapped_column(String(30))
    subject: Mapped[str] = mapped_column(String(500))
    risk: Mapped[str] = mapped_column(String(12))
    score: Mapped[int] = mapped_column(Integer)
    findings_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    owner: Mapped[User] = relationship(back_populates="scans")


class AuditLog(Base):
    """Append-only record of security-relevant actions (admin changes,
    bootstrap promotion, logout, scan deletion). Never store secrets here."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    actor_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    action: Mapped[str] = mapped_column(String(60), index=True)
    target: Mapped[str] = mapped_column(String(120), default="")
    detail: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class AuthToken(Base):
    """Single-use, expiring token for password reset / email verification.

    Only the SHA-256 hash is stored, so a database leak does not hand out
    usable reset links. ``used_at`` is set on redemption (and when a newer
    token for the same purpose supersedes this one)."""

    __tablename__ = "auth_tokens"
    __table_args__ = (Index("ix_auth_tokens_hash", "token_hash"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    purpose: Mapped[str] = mapped_column(String(30), index=True)  # password_reset | email_verify
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class LearningProgress(Base):
    """Per-user Learning Center progress, one row per lesson slug."""

    __tablename__ = "learning_progress"
    __table_args__ = (UniqueConstraint("user_id", "lesson_slug", name="uq_learning_user_lesson"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    lesson_slug: Mapped[str] = mapped_column(String(80))
    completed: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class ThreatIntelCheck(Base):
    """Record of a threat-intel provider attempt (for status/last-checked).

    Stores provider/kind/status only — never the looked-up value or any key."""

    __tablename__ = "threat_intel_checks"

    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(30), index=True)
    kind: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(20))  # ok | unavailable | error | unsupported
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
