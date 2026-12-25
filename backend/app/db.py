import logging

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import settings

log = logging.getLogger("aegisnova.db")

_is_sqlite = settings.database_url.startswith("sqlite")
connect_args = {"check_same_thread": False} if _is_sqlite else {}
engine = create_engine(settings.database_url, connect_args=connect_args, pool_pre_ping=True)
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
    "mfa_secret": ("VARCHAR(64)", "VARCHAR(64)"),
    "mfa_pending_secret": ("VARCHAR(64)", "VARCHAR(64)"),
    "mfa_recovery_hashes": ("TEXT NOT NULL DEFAULT '[]'", "TEXT NOT NULL DEFAULT '[]'"),
}

_ADDED_INDEXES = (
    "CREATE INDEX IF NOT EXISTS ix_scans_user_created ON scans (user_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_scans_user_risk ON scans (user_id, risk)",
    "CREATE INDEX IF NOT EXISTS ix_scans_user_type ON scans (user_id, scan_type)",
)


def ensure_schema() -> None:
    """Create missing tables and idempotently add post-release columns/indexes.

    This is a lightweight stand-in for migrations (Alembic is in requirements
    for when schema changes outgrow additive columns). Safe to run on every
    startup: it only adds what is missing and never drops or rewrites data.
    """
    from . import models  # noqa: F401  (registers tables on Base.metadata)

    Base.metadata.create_all(bind=engine)
    dialect = engine.dialect.name
    inspector = inspect(engine)
    if "users" in inspector.get_table_names():
        existing = {column["name"] for column in inspector.get_columns("users")}
        missing = [name for name in _ADDED_USER_COLUMNS if name not in existing]
        if missing:
            with engine.begin() as connection:
                for name in missing:
                    sqlite_ddl, postgres_ddl = _ADDED_USER_COLUMNS[name]
                    ddl = sqlite_ddl if dialect == "sqlite" else postgres_ddl
                    connection.execute(text(f"ALTER TABLE users ADD COLUMN {name} {ddl}"))
                    log.warning("Schema upgrade: added users.%s", name)
    if "scans" in inspector.get_table_names():
        with engine.begin() as connection:
            for statement in _ADDED_INDEXES:
                connection.execute(text(statement))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
