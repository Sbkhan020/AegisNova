import logging

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import settings

log = logging.getLogger("aegisnova.db")

_is_sqlite = settings.database_url.startswith("sqlite")
connect_args = {"check_same_thread": False} if _is_sqlite else {}
# SQLite (dev default) keeps SQLAlchemy's file pool; PostgreSQL gets an
# explicit bounded pool with recycling so idle connections dropped by the
# server/proxy are replaced instead of surfacing as request errors.
_pool_kwargs = (
    {} if _is_sqlite
    else {"pool_size": 5, "max_overflow": 10, "pool_recycle": 1800, "pool_timeout": 30}
)
engine = create_engine(
    settings.database_url, connect_args=connect_args, pool_pre_ping=True, **_pool_kwargs
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    pass


if _is_sqlite:

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        # Without foreign_keys=ON, SQLite ignores ON DELETE CASCADE entirely.
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.close()


# Columns added after the first release. create_all() never alters existing
# tables, so existing installs need these added explicitly or every query
# touching the new fields would fail after upgrade.
_ADDED_USER_COLUMNS = {
    # column name -> (sqlite type/default, postgres type/default)
    "is_active": ("BOOLEAN NOT NULL DEFAULT 1", "BOOLEAN NOT NULL DEFAULT TRUE"),
    "token_version": ("INTEGER NOT NULL DEFAULT 0", "INTEGER NOT NULL DEFAULT 0"),
    "failed_logins": ("INTEGER NOT NULL DEFAULT 0", "INTEGER NOT NULL DEFAULT 0"),
    "last_login_at": ("DATETIME", "TIMESTAMPTZ"),
    "locked_until": ("DATETIME", "TIMESTAMPTZ"),
    # Round 2. Legacy accounts default to verified (1/TRUE) so enabling
    # REQUIRE_EMAIL_VERIFICATION later does not lock out pre-existing users;
    # new registrations explicitly start unverified via the ORM default.
    "is_verified": ("BOOLEAN NOT NULL DEFAULT 1", "BOOLEAN NOT NULL DEFAULT TRUE"),
    "mfa_enabled": ("BOOLEAN NOT NULL DEFAULT 0", "BOOLEAN NOT NULL DEFAULT FALSE"),
    # Round 3: MFA secrets are stored encrypted ("enc:v1:" + Fernet token),
    # which needs more than the original VARCHAR(64) on PostgreSQL.
    "mfa_secret": ("VARCHAR(255)", "VARCHAR(255)"),
    "mfa_pending_secret": ("VARCHAR(255)", "VARCHAR(255)"),
    "mfa_recovery_hashes": ("TEXT NOT NULL DEFAULT '[]'", "TEXT NOT NULL DEFAULT '[]'"),
    "mfa_last_timestep": ("INTEGER NOT NULL DEFAULT 0", "INTEGER NOT NULL DEFAULT 0"),
}

# (table, statement) — applied only when the table exists, so a legacy DB
# missing a newer table (create_all adds it with its indexes anyway) is fine.
_ADDED_INDEXES = (
    ("scans", "CREATE INDEX IF NOT EXISTS ix_scans_user_created ON scans (user_id, created_at)"),
    ("scans", "CREATE INDEX IF NOT EXISTS ix_scans_user_risk ON scans (user_id, risk)"),
    ("scans", "CREATE INDEX IF NOT EXISTS ix_scans_user_type ON scans (user_id, scan_type)"),
    ("users", "CREATE INDEX IF NOT EXISTS ix_users_role_active ON users (role, is_active)"),
    ("auth_tokens",
     "CREATE INDEX IF NOT EXISTS ix_auth_tokens_user_purpose_used "
     "ON auth_tokens (user_id, purpose, used_at)"),
    ("auth_tokens",
     "CREATE INDEX IF NOT EXISTS ix_auth_tokens_expires ON auth_tokens (expires_at)"),
    ("audit_log",
     "CREATE INDEX IF NOT EXISTS ix_audit_log_actor_created ON audit_log (actor_id, created_at)"),
    ("audit_log",
     "CREATE INDEX IF NOT EXISTS ix_audit_log_action_created ON audit_log (action, created_at)"),
    ("threat_intel_checks",
     "CREATE INDEX IF NOT EXISTS ix_threat_intel_provider_checked "
     "ON threat_intel_checks (provider, checked_at)"),
    ("refresh_sessions",
     "CREATE INDEX IF NOT EXISTS ix_refresh_sessions_user_revoked "
     "ON refresh_sessions (user_id, revoked_at)"),
    ("refresh_sessions",
     "CREATE INDEX IF NOT EXISTS ix_refresh_sessions_family ON refresh_sessions (family_id)"),
    ("refresh_sessions",
     "CREATE INDEX IF NOT EXISTS ix_refresh_sessions_expires ON refresh_sessions (expires_at)"),
)


def ensure_schema() -> None:
    """Create missing tables and idempotently add post-release columns/indexes.

    Alembic (backend/alembic/, ``alembic upgrade head``) is the authoritative
    migration path, especially for PostgreSQL. This startup safety net keeps
    existing SQLite installs and not-yet-migrated deployments working: it
    only adds what is missing and never drops or rewrites data. Safe to run
    on every startup.
    """
    from . import models  # noqa: F401  (registers tables on Base.metadata)

    dialect = engine.dialect.name
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    columns: dict = {}
    if "users" in tables:
        # Add columns before create_all: it also creates model indexes, and
        # ix_users_role_active needs is_active to exist on legacy tables.
        columns = {column["name"]: column for column in inspector.get_columns("users")}
        missing = [name for name in _ADDED_USER_COLUMNS if name not in columns]
        if missing:
            with engine.begin() as connection:
                for name in missing:
                    sqlite_ddl, postgres_ddl = _ADDED_USER_COLUMNS[name]
                    ddl = sqlite_ddl if dialect == "sqlite" else postgres_ddl
                    connection.execute(text(f"ALTER TABLE users ADD COLUMN {name} {ddl}"))
                    log.warning("Schema upgrade: added users.%s", name)
    Base.metadata.create_all(bind=engine)
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    if "users" in tables:
        if dialect == "postgresql":
            # Widen pre-round-3 MFA columns so encrypted secrets fit.
            for name in ("mfa_secret", "mfa_pending_secret"):
                column = columns.get(name)
                length = getattr(column["type"], "length", None) if column else None
                if length is not None and length < 255:
                    with engine.begin() as connection:
                        connection.execute(text(
                            f"ALTER TABLE users ALTER COLUMN {name} TYPE VARCHAR(255)"))
                    log.warning("Schema upgrade: widened users.%s to VARCHAR(255)", name)
    with engine.begin() as connection:
        for table, statement in _ADDED_INDEXES:
            if table in tables:
                connection.execute(text(statement))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
