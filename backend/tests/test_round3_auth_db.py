"""Round-3 backend auth/DB tests: refresh-token rotation + reuse detection,
per-session logout/revoke, MFA encryption/replay/lockout, config URL
normalization, Alembic baseline, PostgreSQL DDL, Redis storage regression."""

import itertools
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

os.environ.setdefault("SECRET_KEY", "test-only-secret-key-for-pytest-0123456789abcdef")
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("RATE_LIMIT_ENABLED", "false")
if "DATABASE_URL" not in os.environ:
    _tmpdir = tempfile.mkdtemp(prefix="aegisnova-tests-r3-")
    os.environ["DATABASE_URL"] = f"sqlite:///{_tmpdir}/test.db"

import jwt as pyjwt
from fastapi.testclient import TestClient

from app.config import Settings, settings
from app.db import SessionLocal
from app.main import app
from app.models import RefreshSession, User
from app.security import hash_password, totp_code

client = TestClient(app)
_counter = itertools.count(1)
PASSWORD = "correct-horse-9"
BACKEND_DIR = Path(__file__).resolve().parent.parent


def register():
    email = f"r3auth{next(_counter)}@example.com"
    response = client.post(
        "/api/auth/register",
        json={"name": "Round Three", "email": email, "password": PASSWORD},
    )
    assert response.status_code == 200, response.text
    return email, response.json()


def login(email, **extra):
    return client.post("/api/auth/login",
                       json={"email": email, "password": PASSWORD, **extra})


def headers(token):
    return {"Authorization": f"Bearer {token}"}


def db_user(email):
    with SessionLocal() as db:
        return db.query(User).filter(User.email == email).one()


class RefreshTokenTests(unittest.TestCase):
    def test_register_and_login_issue_refresh_and_jwt_claims(self):
        email, body = register()
        self.assertIn("refresh_token", body)
        self.assertEqual(body["expires_in"], settings.access_token_minutes * 60)
        claims = pyjwt.decode(body["access_token"],
                              options={"verify_signature": False})
        self.assertEqual(claims["typ"], "access")
        self.assertIn("sid", claims)
        self.assertEqual(claims["exp"] - claims["iat"],
                         settings.access_token_minutes * 60)
        # Stored refresh token is a hash, never the plaintext.
        with SessionLocal() as db:
            row = db.query(RefreshSession).filter(
                RefreshSession.family_id == claims["sid"]).one()
            self.assertNotEqual(row.token_hash, body["refresh_token"])
            self.assertEqual(len(row.token_hash), 64)
        self.assertIn("refresh_token", login(email).json())

    def test_rotation_then_reuse_revokes_family(self):
        _, body = register()
        rotated = client.post("/api/auth/refresh",
                              json={"refresh_token": body["refresh_token"]})
        self.assertEqual(rotated.status_code, 200, rotated.text)
        new = rotated.json()
        self.assertNotEqual(new["refresh_token"], body["refresh_token"])
        self.assertEqual(
            client.get("/api/auth/me", headers=headers(new["access_token"])).status_code,
            200)
        # Replaying the rotated-out token = theft: whole family dies,
        # including the legitimately rotated replacement and access token.
        reuse = client.post("/api/auth/refresh",
                            json={"refresh_token": body["refresh_token"]})
        self.assertEqual(reuse.status_code, 401)
        self.assertEqual(
            client.post("/api/auth/refresh",
                        json={"refresh_token": new["refresh_token"]}).status_code, 401)
        self.assertEqual(
            client.get("/api/auth/me", headers=headers(new["access_token"])).status_code,
            401)

    def test_expired_and_unknown_refresh_401(self):
        _, body = register()
        with SessionLocal() as db:
            row = db.query(RefreshSession).filter(
                RefreshSession.user_id == body["user"]["id"]).one()
            row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            db.commit()
        self.assertEqual(
            client.post("/api/auth/refresh",
                        json={"refresh_token": body["refresh_token"]}).status_code, 401)
        self.assertEqual(
            client.post("/api/auth/refresh",
                        json={"refresh_token": "x" * 64}).status_code, 401)

    def test_logout_with_refresh_revokes_only_that_session(self):
        email, first = register()
        second = login(email).json()
        out = client.post("/api/auth/logout",
                          json={"refresh_token": first["refresh_token"]},
                          headers=headers(first["access_token"]))
        self.assertEqual(out.status_code, 200, out.text)
        self.assertEqual(out.json()["scope"], "session")
        # That session's access + refresh are dead; the other session lives.
        self.assertEqual(client.get(
            "/api/auth/me", headers=headers(first["access_token"])).status_code, 401)
        self.assertEqual(client.post(
            "/api/auth/refresh",
            json={"refresh_token": first["refresh_token"]}).status_code, 401)
        self.assertEqual(client.get(
            "/api/auth/me", headers=headers(second["access_token"])).status_code, 200)
        self.assertEqual(client.post(
            "/api/auth/refresh",
            json={"refresh_token": second["refresh_token"]}).status_code, 200)

    def test_sessions_list_and_delete_one(self):
        email, first = register()
        second = login(email).json()
        listed = client.get("/api/auth/sessions",
                            headers=headers(second["access_token"])).json()
        self.assertEqual(len(listed["sessions"]), 2)
        self.assertTrue(listed["sessions"][0]["current"])
        other = [s for s in listed["sessions"] if not s["current"]][0]
        # Another account cannot revoke it (404, existence not leaked).
        _, stranger = register()
        self.assertEqual(client.delete(
            f"/api/auth/sessions/{other['id']}",
            headers=headers(stranger["access_token"])).status_code, 404)
        self.assertEqual(client.delete(
            f"/api/auth/sessions/{other['id']}",
            headers=headers(second["access_token"])).status_code, 200)
        self.assertEqual(client.get(
            "/api/auth/me", headers=headers(first["access_token"])).status_code, 401)
        self.assertEqual(client.get(
            "/api/auth/me", headers=headers(second["access_token"])).status_code, 200)

    def test_password_reset_and_admin_disable_revoke_refresh(self):
        email, body = register()
        token = client.post("/api/auth/password-reset/request",
                            json={"email": email}).json()["dev_reset_token"]
        done = client.post("/api/auth/password-reset/confirm",
                           json={"token": token, "new_password": "new-horse-99"})
        self.assertEqual(done.status_code, 200, done.text)
        self.assertEqual(client.post(
            "/api/auth/refresh",
            json={"refresh_token": body["refresh_token"]}).status_code, 401)

        # Admin disable: promote a second account directly, disable target.
        admin_email, admin = register()
        with SessionLocal() as db:
            row = db.query(User).filter(User.email == admin_email).one()
            row.role = "admin"
            db.commit()
        target_email, target = register()
        patched = client.patch(
            f"/api/admin/users/{target['user']['id']}", json={"is_active": False},
            headers=headers(admin["access_token"]))
        self.assertEqual(patched.status_code, 200, patched.text)
        self.assertEqual(client.post(
            "/api/auth/refresh",
            json={"refresh_token": target["refresh_token"]}).status_code, 401)


class MfaRound3Tests(unittest.TestCase):
    def _enable_mfa(self, email, body):
        auth = headers(body["access_token"])
        setup = client.post("/api/auth/mfa/setup", headers=auth).json()
        secret = setup["secret"]
        enabled = client.post("/api/auth/mfa/enable",
                              json={"code": totp_code(secret)}, headers=auth)
        assert enabled.status_code == 200, enabled.text
        return secret, enabled.json()["recovery_codes"]

    def test_secret_encrypted_at_rest_and_recovery_hashed(self):
        email, body = register()
        secret, recovery = self._enable_mfa(email, body)
        row = db_user(email)
        self.assertTrue(row.mfa_secret.startswith("enc:v1:"))
        self.assertNotIn(secret, row.mfa_secret)
        stored = json.loads(row.mfa_recovery_hashes)
        self.assertEqual(len(stored), 8)
        for code in recovery:
            self.assertNotIn(code, stored)
            self.assertTrue(all(len(h) == 64 for h in stored))

    def test_legacy_plaintext_secret_migrates_on_login(self):
        email, body = register()
        secret, _ = self._enable_mfa(email, body)
        with SessionLocal() as db:  # simulate a pre-round-3 row
            row = db.query(User).filter(User.email == email).one()
            row.mfa_secret = secret
            row.mfa_last_timestep = 0
            db.commit()
        self.assertEqual(login(email, mfa_code=totp_code(secret)).status_code, 200)
        self.assertTrue(db_user(email).mfa_secret.startswith("enc:v1:"))

    def test_mfa_failures_count_toward_lockout(self):
        email, body = register()
        secret, _ = self._enable_mfa(email, body)
        wrong = "000000" if totp_code(secret) != "000000" else "111111"
        for _ in range(10):
            self.assertEqual(login(email, mfa_code=wrong).status_code, 401)
        # Locked: even the correct password + code is refused for now.
        self.assertEqual(login(email, mfa_code=totp_code(secret)).status_code, 429)

    def test_mfa_enable_revokes_other_sessions(self):
        email, first = register()
        second = login(email).json()
        self._enable_mfa(email, first)
        self.assertEqual(client.post(
            "/api/auth/refresh",
            json={"refresh_token": second["refresh_token"]}).status_code, 401)
        self.assertEqual(client.post(
            "/api/auth/refresh",
            json={"refresh_token": first["refresh_token"]}).status_code, 200)


class PasswordAndConfigTests(unittest.TestCase):
    def test_argon2id_hash_format(self):
        self.assertTrue(hash_password(PASSWORD).startswith("$argon2id$"))
        email, _ = register()
        self.assertTrue(db_user(email).password_hash.startswith("$argon2id$"))

    def test_postgres_url_normalization(self):
        base = {"secret_key": "x" * 40, "_env_file": None}
        for raw in ("postgres://u:p@host/db", "postgresql://u:p@host/db"):
            cfg = Settings(database_url=raw, **base)
            self.assertEqual(cfg.database_url, "postgresql+psycopg://u:p@host/db")
        cfg = Settings(database_url="postgresql+psycopg://u:p@host/db", **base)
        self.assertEqual(cfg.database_url, "postgresql+psycopg://u:p@host/db")

    def test_production_guards_and_redis_validation(self):
        base = {"secret_key": "Ab3dEf7hIjKlMnOpQrStUvWxYz0123456789", "_env_file": None}
        with self.assertRaises(Exception):  # SQLite banned in production
            Settings(environment="production",
                     database_url="sqlite:///./x.db", **base)
        with self.assertRaises(Exception):  # bogus REDIS_URL scheme
            Settings(redis_url="http://localhost:6379", **base)
        cfg = Settings(redis_url="redis://localhost:6379/0", **base)
        self.assertEqual(cfg.rate_limit_storage, "redis")
        self.assertEqual(Settings(**base).rate_limit_storage, "memory")

    def test_redis_storage_constructs(self):
        # Regression: slowapi[redis] pinned redis-py<4, which crashes on
        # Python 3.12 (distutils) as soon as REDIS_URL is set. Constructing
        # storage must work even with no server listening.
        from limits.storage import storage_from_string

        storage = storage_from_string("redis://127.0.0.1:6399/0")
        self.assertEqual(type(storage).__name__, "RedisStorage")
        self.assertFalse(storage.check())  # unreachable, but no crash

    def test_postgresql_ddl_compiles_with_indexes(self):
        from sqlalchemy.dialects import postgresql
        from sqlalchemy.schema import CreateIndex, CreateTable

        from app.db import Base

        dialect = postgresql.dialect()
        ddl = "\n".join(
            str(CreateTable(table).compile(dialect=dialect))
            for table in Base.metadata.sorted_tables
        )
        self.assertIn("refresh_sessions", ddl)
        self.assertIn("mfa_last_timestep", ddl)
        index_names = {
            index.name
            for table in Base.metadata.tables.values()
            for index in table.indexes
        }
        for expected in ("ix_users_role_active", "ix_refresh_sessions_family",
                         "ix_auth_tokens_user_purpose_used",
                         "ix_audit_log_action_created",
                         "ix_scans_user_created"):
            self.assertIn(expected, index_names)
        # Every index compiles for PostgreSQL too.
        for table in Base.metadata.tables.values():
            for index in table.indexes:
                str(CreateIndex(index).compile(dialect=dialect))


class AlembicTests(unittest.TestCase):
    def _alembic(self, db_path, *args):
        env = dict(os.environ)
        env["DATABASE_URL"] = f"sqlite:///{db_path}"
        env.setdefault("SECRET_KEY",
                       "test-only-secret-key-for-pytest-0123456789abcdef")
        result = subprocess.run(
            [sys.executable, "-m", "alembic", *args],
            cwd=BACKEND_DIR, env=env, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def test_upgrade_fresh_and_legacy(self):
        import sqlite3

        tmp = tempfile.mkdtemp(prefix="aegisnova-alembic-")
        fresh = Path(tmp) / "fresh.db"
        self._alembic(fresh, "upgrade", "head")
        self._alembic(fresh, "check")  # no drift vs models
        conn = sqlite3.connect(fresh)
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"users", "refresh_sessions", "auth_tokens"} <= tables)
        conn.close()

        legacy = Path(tmp) / "legacy.db"
        conn = sqlite3.connect(legacy)
        conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(254) UNIQUE,"
            " name VARCHAR(80), password_hash VARCHAR(255), role VARCHAR(10),"
            " created_at DATETIME)")
        conn.execute(
            "INSERT INTO users (email, name, password_hash, role)"
            " VALUES ('legacy@example.com', 'Legacy', 'x', 'user')")
        conn.commit()
        conn.close()
        self._alembic(legacy, "upgrade", "head")
        conn = sqlite3.connect(legacy)
        row = conn.execute(
            "SELECT email, is_verified, mfa_last_timestep FROM users").fetchone()
        self.assertEqual(row, ("legacy@example.com", 1, 0))  # data preserved
        conn.close()


if __name__ == "__main__":
    unittest.main()
