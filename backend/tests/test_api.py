"""API tests: auth, authz/IDOR, uploads, redaction, assistant, admin, migration.

Runs against a throwaway SQLite database (see conftest.py). Each test uses a
unique email so tests stay independent within the shared test database.
"""

import itertools
import os
import tempfile
import unittest

# Also allow running under plain unittest (conftest.py is pytest-only).
os.environ.setdefault("SECRET_KEY", "test-only-secret-key-for-pytest-0123456789abcdef")
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("RATE_LIMIT_ENABLED", "false")
if "DATABASE_URL" not in os.environ:
    os.environ["DATABASE_URL"] = f"sqlite:///{tempfile.mkdtemp(prefix='aegisnova-tests-')}/test.db"

import jwt as pyjwt
from fastapi.testclient import TestClient

from app.config import settings
from app.db import SessionLocal
from app.main import app, limiter
from app.models import AuditLog, User

client = TestClient(app)
_counter = itertools.count(1)
PASSWORD = "correct-horse-battery-42"


def unique_email() -> str:
    return f"user{next(_counter)}@example.com"


def register(email: str | None = None, password: str = PASSWORD):
    email = email or unique_email()
    response = client.post(
        "/api/auth/register",
        json={"name": "Test User", "email": email, "password": password},
    )
    assert response.status_code == 200, response.text
    return email, response.json()


def auth_headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def make_admin(email: str) -> None:
    with SessionLocal() as db:
        user = db.query(User).filter(User.email == email).first()
        user.role = "admin"
        db.commit()


class AuthTests(unittest.TestCase):
    def test_register_login_me_flow_and_headers(self):
        email, body = register()
        self.assertEqual(body["token_type"], "bearer")
        self.assertEqual(body["user"]["email"], email)
        self.assertEqual(body["user"]["role"], "user")

        me = client.get("/api/auth/me", headers=auth_headers(body["access_token"]))
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["email"], email)
        self.assertEqual(me.headers["x-content-type-options"], "nosniff")
        self.assertIn("default-src 'none'", me.headers["content-security-policy"])
        self.assertTrue(me.headers["x-request-id"])

        login = client.post("/api/auth/login", json={"email": email, "password": PASSWORD})
        self.assertEqual(login.status_code, 200)
        self.assertIn("access_token", login.json())

    def test_duplicate_register_409(self):
        email, _ = register()
        again = client.post(
            "/api/auth/register",
            json={"name": "Other User", "email": email, "password": PASSWORD},
        )
        self.assertEqual(again.status_code, 409)

    def test_wrong_password_and_unknown_email_both_401(self):
        email, _ = register()
        wrong = client.post("/api/auth/login", json={"email": email, "password": "wrong-password-1"})
        unknown = client.post(
            "/api/auth/login", json={"email": unique_email(), "password": "wrong-password-1"}
        )
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(unknown.status_code, 401)
        self.assertEqual(wrong.json()["detail"], unknown.json()["detail"])

    def test_validation_rejects_common_password_whitespace_name_extra_fields(self):
        common = client.post(
            "/api/auth/register",
            json={"name": "Test User", "email": unique_email(), "password": "password123"},
        )
        self.assertEqual(common.status_code, 422)
        blank_name = client.post(
            "/api/auth/register",
            json={"name": "   ", "email": unique_email(), "password": PASSWORD},
        )
        self.assertEqual(blank_name.status_code, 422)
        extra = client.post(
            "/api/auth/register",
            json={"name": "Test User", "email": unique_email(), "password": PASSWORD,
                  "role": "admin"},
        )
        self.assertEqual(extra.status_code, 422)

    def test_tampered_and_wrong_audience_tokens_401(self):
        _, body = register()
        token = body["access_token"]
        tampered = token[:-2] + ("aa" if not token.endswith("aa") else "bb")
        self.assertEqual(
            client.get("/api/auth/me", headers=auth_headers(tampered)).status_code, 401
        )
        payload = pyjwt.decode(token, options={"verify_signature": False})
        payload["aud"] = "someone-else"
        wrong_aud = pyjwt.encode(payload, settings.secret_key, algorithm="HS256")
        self.assertEqual(
            client.get("/api/auth/me", headers=auth_headers(wrong_aud)).status_code, 401
        )
        self.assertEqual(client.get("/api/auth/me").status_code, 401)

    def test_logout_revokes_token(self):
        email, body = register()
        headers = auth_headers(body["access_token"])
        self.assertEqual(client.post("/api/auth/logout", headers=headers).status_code, 200)
        self.assertEqual(client.get("/api/auth/me", headers=headers).status_code, 401)
        # A fresh login still works and gets a working token.
        login = client.post("/api/auth/login", json={"email": email, "password": PASSWORD})
        self.assertEqual(login.status_code, 200)
        fresh = auth_headers(login.json()["access_token"])
        self.assertEqual(client.get("/api/auth/me", headers=fresh).status_code, 200)

    def test_login_lockout_after_repeated_failures(self):
        email, _ = register()
        for _ in range(10):
            response = client.post(
                "/api/auth/login", json={"email": email, "password": "wrong-password-1"}
            )
            self.assertEqual(response.status_code, 401)
        locked = client.post("/api/auth/login", json={"email": email, "password": PASSWORD})
        self.assertEqual(locked.status_code, 429)


class ScanTests(unittest.TestCase):
    def test_url_scan_redacts_stored_subject(self):
        _, body = register()
        headers = auth_headers(body["access_token"])
        created = client.post(
            "/api/scans/url",
            json={"url": "https://example.com/reset?token=supersecretvalue"},
            headers=headers,
        )
        self.assertEqual(created.status_code, 200, created.text)
        self.assertNotIn("supersecretvalue", created.json()["subject"])
        detail = client.get(f"/api/scans/{created.json()['id']}", headers=headers)
        self.assertEqual(detail.status_code, 200)
        self.assertNotIn("supersecretvalue", detail.text)

    def test_idor_other_user_cannot_read_or_delete_scan(self):
        _, owner = register()
        _, stranger = register()
        created = client.post(
            "/api/scans/url",
            json={"url": "https://example.com/"},
            headers=auth_headers(owner["access_token"]),
        )
        scan_id = created.json()["id"]
        stranger_headers = auth_headers(stranger["access_token"])
        self.assertEqual(client.get(f"/api/scans/{scan_id}", headers=stranger_headers).status_code, 404)
        self.assertEqual(client.delete(f"/api/scans/{scan_id}", headers=stranger_headers).status_code, 404)
        # Owner can delete; afterwards it is gone.
        owner_headers = auth_headers(owner["access_token"])
        self.assertEqual(client.delete(f"/api/scans/{scan_id}", headers=owner_headers).status_code, 204)
        self.assertEqual(client.get(f"/api/scans/{scan_id}", headers=owner_headers).status_code, 404)

    def test_pagination_and_dashboard_aggregation(self):
        _, body = register()
        headers = auth_headers(body["access_token"])
        for url in ("https://example.com/", "http://192.168.1.10/admin", "https://bit.ly/abc"):
            response = client.post("/api/scans/url", json={"url": url}, headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
        page = client.get("/api/scans?limit=2&offset=0", headers=headers)
        self.assertEqual(len(page.json()), 2)
        page2 = client.get("/api/scans?limit=2&offset=2", headers=headers)
        self.assertEqual(len(page2.json()), 1)
        self.assertEqual(client.get("/api/scans?limit=0", headers=headers).status_code, 422)

        dash = client.get("/api/dashboard", headers=headers).json()
        self.assertEqual(dash["total_scans"], 3)
        self.assertEqual(dash["high_risk"] + dash["medium_risk"] + dash["low_risk"], 3)
        self.assertEqual(dash["by_type"], {"url": 3})
        self.assertEqual(sum(dash["by_risk"].values()), 3)
        self.assertEqual(len(dash["recent"]), 3)
        self.assertEqual(sum(day["scans"] for day in dash["last_30_days"]), 3)
        self.assertGreater(dash["avg_score"], 0)

    def test_email_scan_with_headers(self):
        _, body = register()
        response = client.post(
            "/api/scans/email",
            json={
                "content": "Urgent: verify your account password immediately please",
                "headers": "From: Bank <alerts@random.example>\n"
                           "Authentication-Results: mx; spf=fail dmarc=fail\n",
            },
            headers=auth_headers(body["access_token"]),
        )
        self.assertEqual(response.status_code, 200, response.text)
        findings = " | ".join(response.json()["findings"])
        self.assertIn("SPF check failed", findings)
        self.assertTrue(response.json()["metadata"]["headers_provided"])

    def test_file_upload_checks(self):
        _, body = register()
        headers = auth_headers(body["access_token"])
        disguised = client.post(
            "/api/scans/file",
            files={"file": ("../../evil.pdf", b"MZ" + b"\x00" * 50)},
            headers=headers,
        )
        self.assertEqual(disguised.status_code, 200, disguised.text)
        self.assertEqual(disguised.json()["subject"], "evil.pdf")
        self.assertIn("sha256", disguised.json()["metadata"])

        empty = client.post(
            "/api/scans/file", files={"file": ("empty.txt", b"")}, headers=headers
        )
        self.assertEqual(empty.status_code, 400)

        original_limit = settings.max_upload_bytes
        settings.max_upload_bytes = 1024
        try:
            too_big = client.post(
                "/api/scans/file", files={"file": ("big.txt", b"A" * 2048)}, headers=headers
            )
        finally:
            settings.max_upload_bytes = original_limit
        self.assertEqual(too_big.status_code, 413)

    def test_unauthenticated_scan_rejected(self):
        self.assertEqual(
            client.post("/api/scans/url", json={"url": "https://example.com/"}).status_code, 401
        )


class AssistantTests(unittest.TestCase):
    def test_intent_routing_and_honest_fallback(self):
        _, body = register()
        headers = auth_headers(body["access_token"])
        phishing = client.post(
            "/api/assistant", json={"message": "How do I spot a phishing email?"}, headers=headers
        )
        self.assertEqual(phishing.status_code, 200)
        self.assertEqual(phishing.json()["mode"], "fallback")
        self.assertIsNone(phishing.json()["provider"])
        self.assertEqual(phishing.json()["lesson_slug"], "phishing")

        fallback = client.post(
            "/api/assistant", json={"message": "What is the weather today?"}, headers=headers
        )
        self.assertIsNone(fallback.json()["lesson_slug"])
        self.assertIn("rule-based", fallback.json()["reply"])

        self.assertEqual(
            client.post("/api/assistant", json={"message": "hello"}).status_code, 401
        )

    def test_scan_explanation_uses_only_own_scans(self):
        _, owner = register()
        client.post(
            "/api/scans/url",
            json={"url": "http://192.168.1.10/admin"},
            headers=auth_headers(owner["access_token"]),
        )
        mine = client.post(
            "/api/assistant",
            json={"message": "explain my latest report"},
            headers=auth_headers(owner["access_token"]),
        )
        self.assertIn("url", mine.json()["reply"])

        _, stranger = register()
        theirs = client.post(
            "/api/assistant",
            json={"message": "explain my latest report"},
            headers=auth_headers(stranger["access_token"]),
        )
        self.assertIn("koi saved scan nahi", theirs.json()["reply"])


class AdminTests(unittest.TestCase):
    def test_non_admin_forbidden_and_admin_overview_pagination(self):
        _, plain = register()
        headers = auth_headers(plain["access_token"])
        self.assertEqual(client.get("/api/admin/overview", headers=headers).status_code, 403)
        self.assertEqual(
            client.patch("/api/admin/users/1", json={"is_active": False}, headers=headers).status_code,
            403,
        )

        admin_email, admin = register()
        make_admin(admin_email)
        overview = client.get(
            "/api/admin/overview?limit=2&offset=0", headers=auth_headers(admin["access_token"])
        )
        self.assertEqual(overview.status_code, 200)
        body = overview.json()
        self.assertGreaterEqual(body["users"], 2)
        self.assertEqual(len(body["accounts"]), 2)
        self.assertIn("high_risk_scans", body)
        self.assertIn("is_active", body["accounts"][0])

    def test_admin_disable_revokes_sessions_and_writes_audit(self):
        admin_email, admin = register()
        make_admin(admin_email)
        admin_headers = auth_headers(admin["access_token"])
        target_email, target = register()
        target_id = target["user"]["id"]
        target_headers = auth_headers(target["access_token"])
        self.assertEqual(client.get("/api/auth/me", headers=target_headers).status_code, 200)

        disabled = client.patch(
            f"/api/admin/users/{target_id}", json={"is_active": False}, headers=admin_headers
        )
        self.assertEqual(disabled.status_code, 200, disabled.text)
        self.assertFalse(disabled.json()["is_active"])
        # Existing token dead, fresh login refused with the generic message.
        self.assertEqual(client.get("/api/auth/me", headers=target_headers).status_code, 401)
        login = client.post(
            "/api/auth/login", json={"email": target_email, "password": PASSWORD}
        )
        self.assertEqual(login.status_code, 401)

        with SessionLocal() as db:
            audit = (
                db.query(AuditLog)
                .filter(AuditLog.action == "admin.update_user",
                        AuditLog.target == f"user:{target_id}")
                .first()
            )
        self.assertIsNotNone(audit)

    def test_admin_cannot_disable_or_demote_self(self):
        admin_email, admin = register()
        make_admin(admin_email)
        headers = auth_headers(admin["access_token"])
        own_id = admin["user"]["id"]
        self.assertEqual(
            client.patch(f"/api/admin/users/{own_id}", json={"is_active": False},
                         headers=headers).status_code,
            400,
        )
        self.assertEqual(
            client.patch(f"/api/admin/users/{own_id}", json={"role": "user"},
                         headers=headers).status_code,
            400,
        )
        self.assertEqual(
            client.patch("/api/admin/users/99999999", json={"role": "admin"},
                         headers=headers).status_code,
            404,
        )


class MigrationTests(unittest.TestCase):
    def test_ensure_schema_adds_columns_to_legacy_users_table(self):
        from sqlalchemy import create_engine, inspect, text

        import app.db as db_module

        tmpdir = tempfile.mkdtemp(prefix="aegisnova-legacy-")
        legacy_engine = create_engine(f"sqlite:///{tmpdir}/legacy.db")
        with legacy_engine.begin() as connection:
            connection.execute(text(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(254) UNIQUE, "
                "name VARCHAR(80), password_hash VARCHAR(255), role VARCHAR(10), "
                "created_at DATETIME)"
            ))
            connection.execute(text(
                "INSERT INTO users (email, name, password_hash, role) "
                "VALUES ('legacy@example.com', 'Legacy', 'x', 'user')"
            ))
            connection.execute(text(
                "CREATE TABLE scans (id INTEGER PRIMARY KEY, user_id INTEGER, "
                "scan_type VARCHAR(30), subject VARCHAR(500), risk VARCHAR(12), "
                "score INTEGER, findings_json TEXT, created_at DATETIME)"
            ))
        original_engine = db_module.engine
        db_module.engine = legacy_engine
        try:
            db_module.ensure_schema()
            db_module.ensure_schema()  # idempotent
        finally:
            db_module.engine = original_engine
        columns = {c["name"] for c in inspect(legacy_engine).get_columns("users")}
        self.assertTrue(
            {"is_active", "token_version", "failed_logins", "last_login_at", "locked_until"}
            <= columns
        )
        with legacy_engine.connect() as connection:
            row = connection.execute(
                text("SELECT is_active, token_version FROM users WHERE email='legacy@example.com'")
            ).one()
        self.assertEqual(tuple(row), (1, 0))
        legacy_engine.dispose()


class RateLimitTests(unittest.TestCase):
    def test_login_rate_limit_returns_429(self):
        limiter.enabled = True
        try:
            if hasattr(limiter, "reset"):
                limiter.reset()
            statuses = [
                client.post(
                    "/api/auth/login",
                    json={"email": "ratelimit@example.com", "password": "wrong-password-1"},
                ).status_code
                for _ in range(9)
            ]
        finally:
            limiter.enabled = False
            if hasattr(limiter, "reset"):
                limiter.reset()
        self.assertIn(429, statuses)


if __name__ == "__main__":
    unittest.main()
