"""Round-3 baseline: full schema incl. refresh sessions + MFA encryption cols.

Idempotent by design: AegisNova shipped before Alembic existed, with
``ensure_schema()`` creating tables at startup. This revision therefore
creates whatever is missing (fresh database, or a pre-Alembic install) and
adds/widens columns on an existing ``users`` table instead of assuming an
empty database. It never drops or rewrites existing data.

Downgrade removes only the round-3 additions (refresh_sessions,
users.mfa_last_timestep, round-3 indexes); baseline tables predate Alembic
and dropping them would destroy data on installs that adopted Alembic late.

Revision ID: 0001_round3_baseline
Revises:
Create Date: 2026-12-25
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0001_round3_baseline"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _tables() -> set:
    return set(sa.inspect(op.get_bind()).get_table_names())


def _columns(table: str) -> dict:
    return {c["name"]: c for c in sa.inspect(op.get_bind()).get_columns(table)}


def _index_names(table: str) -> set:
    return {ix["name"] for ix in sa.inspect(op.get_bind()).get_indexes(table)}


def _create_index(name: str, table: str, columns: list, unique: bool = False) -> None:
    if table in _tables() and name not in _index_names(table):
        op.create_index(name, table, columns, unique=unique)


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"
    tables = _tables()

    if "users" not in tables:
        op.create_table(
            "users",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("email", sa.String(254), nullable=False),
            sa.Column("name", sa.String(80), nullable=False),
            sa.Column("password_hash", sa.String(255), nullable=False),
            sa.Column("role", sa.String(10), nullable=False),
            sa.Column("is_active", sa.Boolean(), server_default="1", nullable=False),
            sa.Column("token_version", sa.Integer(), server_default="0", nullable=False),
            sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("failed_logins", sa.Integer(), server_default="0", nullable=False),
            sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
            sa.Column("is_verified", sa.Boolean(), server_default="0", nullable=False),
            sa.Column("mfa_enabled", sa.Boolean(), server_default="0", nullable=False),
            sa.Column("mfa_secret", sa.String(255), nullable=True),
            sa.Column("mfa_pending_secret", sa.String(255), nullable=True),
            sa.Column("mfa_last_timestep", sa.Integer(), server_default="0", nullable=False),
            sa.Column("mfa_recovery_hashes", sa.Text(), server_default="'[]'", nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
    else:
        # Pre-Alembic install: add post-release columns. Legacy accounts
        # default is_verified to true so enabling verification later does
        # not lock out pre-existing users (matches ensure_schema()).
        existing = _columns("users")
        added = {
            "is_active": sa.Column("is_active", sa.Boolean(),
                                   server_default=sa.true(), nullable=False),
            "token_version": sa.Column("token_version", sa.Integer(),
                                       server_default="0", nullable=False),
            "failed_logins": sa.Column("failed_logins", sa.Integer(),
                                       server_default="0", nullable=False),
            "last_login_at": sa.Column("last_login_at", sa.DateTime(timezone=True)),
            "locked_until": sa.Column("locked_until", sa.DateTime(timezone=True)),
            "is_verified": sa.Column("is_verified", sa.Boolean(),
                                     server_default=sa.true(), nullable=False),
            "mfa_enabled": sa.Column("mfa_enabled", sa.Boolean(),
                                     server_default=sa.false(), nullable=False),
            "mfa_secret": sa.Column("mfa_secret", sa.String(255)),
            "mfa_pending_secret": sa.Column("mfa_pending_secret", sa.String(255)),
            "mfa_last_timestep": sa.Column("mfa_last_timestep", sa.Integer(),
                                           server_default="0", nullable=False),
            "mfa_recovery_hashes": sa.Column("mfa_recovery_hashes", sa.Text(),
                                             server_default="'[]'", nullable=False),
        }
        for name, column in added.items():
            if name not in existing:
                op.add_column("users", column)
        if is_pg:
            # Encrypted MFA secrets ("enc:v1:" + Fernet) exceed VARCHAR(64).
            for name in ("mfa_secret", "mfa_pending_secret"):
                length = getattr(existing[name]["type"], "length", None) \
                    if name in existing else None
                if length is not None and length < 255:
                    op.alter_column("users", name, type_=sa.String(255),
                                    existing_type=sa.String(length))

    if "scans" not in tables:
        op.create_table(
            "scans",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(),
                      sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("scan_type", sa.String(30), nullable=False),
            sa.Column("subject", sa.String(500), nullable=False),
            sa.Column("risk", sa.String(12), nullable=False),
            sa.Column("score", sa.Integer(), nullable=False),
            sa.Column("findings_json", sa.Text(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
    if "audit_log" not in tables:
        op.create_table(
            "audit_log",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("actor_id", sa.Integer(),
                      sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("action", sa.String(60), nullable=False),
            sa.Column("target", sa.String(120), nullable=False),
            sa.Column("detail", sa.String(500), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
    if "auth_tokens" not in tables:
        op.create_table(
            "auth_tokens",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(),
                      sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("purpose", sa.String(30), nullable=False),
            sa.Column("token_hash", sa.String(64), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("token_hash"),
        )
    if "refresh_sessions" not in tables:
        op.create_table(
            "refresh_sessions",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(),
                      sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("family_id", sa.String(36), nullable=False),
            sa.Column("token_hash", sa.String(64), nullable=False),
            sa.Column("user_agent", sa.String(300), server_default="", nullable=False),
            sa.Column("ip_address", sa.String(64), server_default="", nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("replaced_by_id", sa.Integer(),
                      sa.ForeignKey("refresh_sessions.id", ondelete="SET NULL"),
                      nullable=True),
            sa.UniqueConstraint("token_hash"),
        )
    if "learning_progress" not in tables:
        op.create_table(
            "learning_progress",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(),
                      sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("lesson_slug", sa.String(80), nullable=False),
            sa.Column("completed", sa.Boolean(), server_default="0", nullable=False),
            sa.Column("score", sa.Integer(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("user_id", "lesson_slug",
                                name="uq_learning_user_lesson"),
        )
    if "threat_intel_checks" not in tables:
        op.create_table(
            "threat_intel_checks",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("provider", sa.String(30), nullable=False),
            sa.Column("kind", sa.String(10), nullable=False),
            sa.Column("status", sa.String(20), nullable=False),
            sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        )
    if "assistant_usage" not in tables:
        op.create_table(
            "assistant_usage",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(),
                      sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("usage_date", sa.String(10), nullable=False),
            sa.Column("request_count", sa.Integer(), server_default="0", nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("user_id", "usage_date",
                                name="uq_assistant_usage_user_day"),
        )

    for name, table, columns, *unique in [
        ("ix_users_email", "users", ["email"], True),
        ("ix_users_role_active", "users", ["role", "is_active"]),
        ("ix_scans_user_id", "scans", ["user_id"]),
        ("ix_scans_user_created", "scans", ["user_id", "created_at"]),
        ("ix_scans_user_risk", "scans", ["user_id", "risk"]),
        ("ix_scans_user_type", "scans", ["user_id", "scan_type"]),
        ("ix_audit_log_actor_id", "audit_log", ["actor_id"]),
        ("ix_audit_log_action", "audit_log", ["action"]),
        ("ix_audit_log_created_at", "audit_log", ["created_at"]),
        ("ix_audit_log_actor_created", "audit_log", ["actor_id", "created_at"]),
        ("ix_audit_log_action_created", "audit_log", ["action", "created_at"]),
        ("ix_auth_tokens_user_id", "auth_tokens", ["user_id"]),
        ("ix_auth_tokens_purpose", "auth_tokens", ["purpose"]),
        ("ix_auth_tokens_user_purpose_used", "auth_tokens",
         ["user_id", "purpose", "used_at"]),
        ("ix_auth_tokens_expires", "auth_tokens", ["expires_at"]),
        ("ix_refresh_sessions_user_id", "refresh_sessions", ["user_id"]),
        ("ix_refresh_sessions_user_revoked", "refresh_sessions",
         ["user_id", "revoked_at"]),
        ("ix_refresh_sessions_family", "refresh_sessions", ["family_id"]),
        ("ix_refresh_sessions_expires", "refresh_sessions", ["expires_at"]),
        ("ix_learning_progress_user_id", "learning_progress", ["user_id"]),
        ("ix_threat_intel_checks_provider", "threat_intel_checks", ["provider"]),
        ("ix_threat_intel_checks_checked_at", "threat_intel_checks", ["checked_at"]),
        ("ix_threat_intel_provider_checked", "threat_intel_checks",
         ["provider", "checked_at"]),
        ("ix_assistant_usage_user_id", "assistant_usage", ["user_id"]),
    ]:
        _create_index(name, table, columns, unique=bool(unique and unique[0]))


def downgrade() -> None:
    """Remove round-3 additions only (see module docstring)."""
    tables = _tables()
    if "refresh_sessions" in tables:
        op.drop_table("refresh_sessions")
    if "users" in tables and "mfa_last_timestep" in _columns("users"):
        with op.batch_alter_table("users") as batch:
            batch.drop_column("mfa_last_timestep")
    for name, table in [
        ("ix_users_role_active", "users"),
        ("ix_auth_tokens_user_purpose_used", "auth_tokens"),
        ("ix_auth_tokens_expires", "auth_tokens"),
        ("ix_audit_log_actor_created", "audit_log"),
        ("ix_audit_log_action_created", "audit_log"),
        ("ix_threat_intel_provider_checked", "threat_intel_checks"),
    ]:
        if table in _tables() and name in _index_names(table):
            op.drop_index(name, table_name=table)
