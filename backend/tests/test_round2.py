"""Round-2 tests: reset/verify, MFA, threat intel (unconfigured), reports,
learning progress, assistant AI/fallback, dashboard, admin health, sessions."""

import itertools
import json
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("SECRET_KEY", "test-only-secret-key-for-pytest-0123456789abcdef")
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("RATE_LIMIT_ENABLED", "false")
if "DATABASE_URL" not in os.environ:
    _tmpdir = tempfile.mkdtemp(prefix="aegisnova-tests-r2-")
    os.environ["DATABASE_URL"] = f"sqlite:///{_tmpdir}/test.db"

from fastapi.testclient import TestClient

from app.analyzers import email_analysis
from app.config import settings
from app.db import SessionLocal
from app.main import app
from app.models import User
from app.security import totp_code

client = TestClient(app)
_counter = itertools.count(1)
PASSWORD = "correct-horse-battery-9"
NEW_PASSWORD = "brand-new-passphrase-7"


def register(password: str = PASSWORD):
    email = f"r2user{next(_counter)}@example.com"
    response = client.post(
        "/api/auth/register",
        json={"name": "Round Two", "email": email, "password": password},
    )
    assert response.status_code == 200, response.text
    return email, response.json()


def headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def login(email: str, password: str = PASSWORD, **extra):
    return client.post("/api/auth/login",
                       json={"email": email, "password": password, **extra})


class PasswordResetTests(unittest.TestCase):
    def test_reset_flow_generic_single_use_and_revokes_sessions(self):
        email, body = register()
        old_token = body["access_token"]

        unknown = client.post("/api/auth/password-reset/request",
                              json={"email": "nobody-here@example.com"})
        self.assertEqual(unknown.status_code, 200)
        self.assertNotIn("dev_reset_token", unknown.json())

        known = client.post("/api/auth/password-reset/request", json={"email": email})
        self.assertEqual(known.status_code, 200)
        self.assertEqual(known.json()["message"], unknown.json()["message"])
        token = known.json()["dev_reset_token"]  # development only

        bad = client.post("/api/auth/password-reset/confirm",
                          json={"token": "x" * 40, "new_password": NEW_PASSWORD})
        self.assertEqual(bad.status_code, 400)

        done = client.post("/api/auth/password-reset/confirm",
                           json={"token": token, "new_password": NEW_PASSWORD})
        self.assertEqual(done.status_code, 200, done.text)
        # Single-use, old session revoked, old password dead, new one works.
        reuse = client.post("/api/auth/password-reset/confirm",
                            json={"token": token, "new_password": PASSWORD})
        self.assertEqual(reuse.status_code, 400)
        self.assertEqual(client.get("/api/auth/me", headers=headers(old_token)).status_code, 401)
        self.assertEqual(login(email, PASSWORD).status_code, 401)
        self.assertEqual(login(email, NEW_PASSWORD).status_code, 200)


class EmailVerificationTests(unittest.TestCase):
    def test_verify_flow(self):
        email, body = register()
        self.assertFalse(body["user"]["is_verified"])
        token = body["dev_verification_token"]
        verified = client.post("/api/auth/verify-email", json={"token": token})
        self.assertEqual(verified.status_code, 200, verified.text)
        self.assertTrue(verified.json()["user"]["is_verified"])
        self.assertEqual(
            client.post("/api/auth/verify-email", json={"token": token}).status_code, 400)

    def test_enforced_only_when_required(self):
        original = settings.require_email_verification
        settings.require_email_verification = True
        try:
            email, body = register()
            self.assertNotIn("access_token", body)
            self.assertEqual(body["status"], "verification_required")
            blocked = login(email)
            self.assertEqual(blocked.status_code, 403)
            self.assertEqual(blocked.json()["detail"], "email_not_verified")
            client.post("/api/auth/verify-email",
                        json={"token": body["dev_verification_token"]})
            self.assertEqual(login(email).status_code, 200)
        finally:
            settings.require_email_verification = original


class MfaTests(unittest.TestCase):
    def test_totp_lifecycle_and_recovery_codes(self):
        email, body = register()
        auth = headers(body["access_token"])
        self.assertFalse(client.get("/api/auth/mfa", headers=auth).json()["enabled"])

        setup = client.post("/api/auth/mfa/setup", headers=auth)
        self.assertEqual(setup.status_code, 200, setup.text)
        secret = setup.json()["secret"]
        self.assertIn("otpauth://totp/", setup.json()["otpauth_url"])

        wrong = client.post("/api/auth/mfa/enable", json={"code": "000000"}, headers=auth)
        if totp_code(secret) == "000000":  # astronomically unlikely; keep test honest
            self.skipTest("TOTP happened to be 000000")
        self.assertEqual(wrong.status_code, 400)

        enabled = client.post("/api/auth/mfa/enable",
                              json={"code": totp_code(secret)}, headers=auth)
        self.assertEqual(enabled.status_code, 200, enabled.text)
        recovery = enabled.json()["recovery_codes"]
        self.assertEqual(len(recovery), 8)

        missing = login(email)
        self.assertEqual(missing.status_code, 401)
        self.assertEqual(missing.json()["detail"], "mfa_required")
        self.assertEqual(login(email, mfa_code="000000").status_code, 401)
        # Round 3 replay protection: the code that enabled MFA is burned and
        # cannot be replayed at login inside the same time-step.
        self.assertEqual(login(email, mfa_code=totp_code(secret)).status_code, 401)

        def next_window():
            # Simulate the authenticator rolling to a fresh time-step
            # without sleeping 30s: clear the last-accepted step.
            with SessionLocal() as db:
                row = db.query(User).filter(User.email == email).one()
                row.mfa_last_timestep = 0
                db.commit()

        next_window()
        self.assertEqual(login(email, mfa_code=totp_code(secret)).status_code, 200)

        # Recovery code works exactly once.
        self.assertEqual(login(email, mfa_code=recovery[0]).status_code, 200)
        self.assertEqual(login(email, mfa_code=recovery[0]).status_code, 401)

        next_window()  # disable needs a fresh code, not the login replay
        bad_disable = client.post(
            "/api/auth/mfa/disable",
            json={"password": "wrong-password-1", "code": totp_code(secret)}, headers=auth)
        self.assertEqual(bad_disable.status_code, 401)
        disabled = client.post(
            "/api/auth/mfa/disable",
            json={"password": PASSWORD, "code": totp_code(secret)}, headers=auth)
        self.assertEqual(disabled.status_code, 200, disabled.text)
        self.assertEqual(login(email).status_code, 200)


class SessionTests(unittest.TestCase):
    def test_list_and_revoke_all(self):
        _, body = register()
        auth = headers(body["access_token"])
        listed = client.get("/api/auth/sessions", headers=auth)
        self.assertEqual(listed.status_code, 200)
        self.assertTrue(listed.json()["sessions"][0]["current"])
        revoked = client.post("/api/auth/sessions/revoke-all", headers=auth)
        self.assertEqual(revoked.status_code, 200)
        self.assertEqual(client.get("/api/auth/me", headers=auth).status_code, 401)


class ThreatIntelTests(unittest.TestCase):
    def setUp(self):
        self._saved = (settings.virustotal_api_key, settings.urlhaus_auth_key,
                       settings.phishtank_api_key)
        settings.virustotal_api_key = settings.urlhaus_auth_key = ""
        settings.phishtank_api_key = ""

    def tearDown(self):
        (settings.virustotal_api_key, settings.urlhaus_auth_key,
         settings.phishtank_api_key) = self._saved

    def test_unconfigured_is_honest(self):
        _, body = register()
        auth = headers(body["access_token"])
        status = client.get("/api/threat-intel/status", headers=auth)
        self.assertEqual(status.status_code, 200)
        for provider in status.json()["providers"].values():
            self.assertFalse(provider["configured"])
            self.assertFalse(provider["available"])

        lookup = client.post("/api/threat-intel/lookup",
                             json={"kind": "domain", "value": "example.com"}, headers=auth)
        self.assertEqual(lookup.status_code, 200, lookup.text)
        data = lookup.json()
        self.assertEqual(data["verdict"], "unknown")
        self.assertFalse(data["available"])
        self.assertTrue(all(p["status"] == "unavailable" for p in data["providers"]))
        self.assertTrue(all(p["checked_at"] and p["source"] for p in data["providers"]))

        status_after = client.get("/api/threat-intel/status", headers=auth).json()
        self.assertIsNotNone(status_after["providers"]["virustotal"]["last_checked_at"])

    def test_validation_and_hash_unsupported_provider(self):
        _, body = register()
        auth = headers(body["access_token"])
        bad = client.post("/api/threat-intel/lookup",
                          json={"kind": "domain", "value": "not a domain!"}, headers=auth)
        self.assertEqual(bad.status_code, 422)
        hashed = client.post("/api/threat-intel/lookup",
                             json={"kind": "hash", "value": "a" * 64}, headers=auth)
        phishtank = [p for p in hashed.json()["providers"] if p["provider"] == "phishtank"][0]
        self.assertEqual(phishtank["status"], "unsupported")


class ReportTests(unittest.TestCase):
    def test_json_and_pdf_owner_admin_only(self):
        email, body = register()
        auth = headers(body["access_token"])
        scan = client.post("/api/scans/url", json={"url": "http://192.168.1.10/admin"},
                           headers=auth).json()

        report = client.get(f"/api/scans/{scan['id']}/report.json", headers=auth)
        self.assertEqual(report.status_code, 200)
        self.assertEqual(report.json()["scan"]["id"], scan["id"])
        self.assertIn("disclaimer", report.json())

        pdf = client.get(f"/api/scans/{scan['id']}/report.pdf", headers=auth)
        self.assertEqual(pdf.status_code, 200)
        self.assertTrue(pdf.content.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", pdf.content)
        self.assertIn("application/pdf", pdf.headers["content-type"])

        _, stranger = register()
        stranger_auth = headers(stranger["access_token"])
        self.assertEqual(client.get(f"/api/scans/{scan['id']}/report.json",
                                    headers=stranger_auth).status_code, 404)
        self.assertEqual(client.get(f"/api/scans/{scan['id']}/report.pdf",
                                    headers=stranger_auth).status_code, 404)

        with SessionLocal() as db:
            admin = db.query(User).filter(User.email == stranger["user"]["email"]).first()
            admin.role = "admin"
            db.commit()
        self.assertEqual(client.get(f"/api/scans/{scan['id']}/report.json",
                                    headers=stranger_auth).status_code, 200)


class LearningTests(unittest.TestCase):
    def test_progress_upsert_and_isolation(self):
        _, body = register()
        auth = headers(body["access_token"])
        empty = client.get("/api/learning/progress", headers=auth).json()
        self.assertEqual(empty["completed_count"], 0)

        saved = client.post("/api/learning/progress",
                            json={"lesson_slug": "phishing", "completed": True, "score": 80},
                            headers=auth)
        self.assertEqual(saved.status_code, 200, saved.text)
        updated = client.post("/api/learning/progress",
                              json={"lesson_slug": "phishing", "completed": True, "score": 95},
                              headers=auth)
        self.assertEqual(updated.json()["score"], 95)
        progress = client.get("/api/learning/progress", headers=auth).json()
        self.assertEqual(progress["tracked_count"], 1)
        self.assertEqual(progress["completed_count"], 1)

        _, other = register()
        other_progress = client.get("/api/learning/progress",
                                    headers=headers(other["access_token"])).json()
        self.assertEqual(other_progress["tracked_count"], 0)
        bad = client.post("/api/learning/progress",
                          json={"lesson_slug": "Bad Slug!", "completed": True}, headers=auth)
        self.assertEqual(bad.status_code, 422)


class AssistantRound2Tests(unittest.TestCase):
    def test_fallback_labelled_and_history_validated(self):
        _, body = register()
        auth = headers(body["access_token"])
        saved = settings.ai_api_key
        settings.ai_api_key = ""
        try:
            reply = client.post(
                "/api/assistant",
                json={"message": "How do I spot phishing?",
                      "history": [{"role": "user", "content": "hello"},
                                  {"role": "assistant", "content": "hi"}]},
                headers=auth)
            self.assertEqual(reply.status_code, 200, reply.text)
            self.assertEqual(reply.json()["mode"], "fallback")
            self.assertIsNone(reply.json()["provider"])
            too_long = client.post(
                "/api/assistant",
                json={"message": "hi",
                      "history": [{"role": "user", "content": "x"}] * 21},
                headers=auth)
            self.assertEqual(too_long.status_code, 422)
        finally:
            settings.ai_api_key = saved

    def test_ai_provider_called_with_history_and_failure_falls_back(self):
        _, body = register()
        auth = headers(body["access_token"])
        saved = (settings.ai_api_key, settings.ai_provider, settings.ai_model,
                 settings.ai_base_url)
        settings.ai_api_key = "test-key-not-real"
        settings.ai_provider = "test-provider"
        settings.ai_model = "test-model"
        settings.ai_base_url = "https://ai.example.test/v1"
        captured = {}

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _limit=-1):
                return json.dumps(
                    {"choices": [{"message": {"content": "AI jawab hai."}}]}).encode()

        def fake_urlopen(request, timeout=None):
            captured["url"] = request.full_url
            captured["payload"] = json.loads(request.data.decode())
            captured["auth"] = request.headers.get("Authorization")
            return FakeResponse()

        try:
            with mock.patch("app.assistant._OPENER.open", fake_urlopen):
                reply = client.post(
                    "/api/assistant",
                    json={"message": "phishing kya hai?",
                          "history": [{"role": "user", "content": "pehle sawal"}]},
                    headers=auth)
            self.assertEqual(reply.json()["mode"], "ai")
            self.assertEqual(reply.json()["provider"], "test-provider")
            self.assertEqual(reply.json()["reply"], "AI jawab hai.")
            self.assertTrue(captured["url"].endswith("/chat/completions"))
            roles = [m["role"] for m in captured["payload"]["messages"]]
            self.assertEqual(roles, ["system", "user", "user"])
            self.assertNotIn("test-key-not-real", reply.text)

            with mock.patch("app.assistant._OPENER.open",
                            side_effect=OSError("down")):
                fallback = client.post("/api/assistant",
                                       json={"message": "phishing?"}, headers=auth)
            self.assertEqual(fallback.json()["mode"], "fallback")
            self.assertIsNone(fallback.json()["provider"])
        finally:
            (settings.ai_api_key, settings.ai_provider, settings.ai_model,
             settings.ai_base_url) = saved


class DashboardAdminTests(unittest.TestCase):
    def test_dashboard_trends_recent_and_notifications(self):
        _, body = register()
        auth = headers(body["access_token"])
        client.post("/api/scans/url", json={"url": "http://192.168.1.10/admin"}, headers=auth)
        client.post("/api/scans/email",
                    json={"content": "Urgent: verify your account password immediately"},
                    headers=auth)
        dash = client.get("/api/dashboard", headers=auth).json()
        self.assertEqual(len(dash["trends_14d"]), 14)
        self.assertEqual(sum(day["scans"] for day in dash["trends_14d"]), 2)
        self.assertEqual(dash["by_type"], {"url": 1, "email": 1})
        self.assertEqual(len(dash["recent_url"]), 1)
        self.assertEqual(len(dash["recent_phishing"]), 1)
        self.assertEqual(dash["recent_file"], [])
        self.assertTrue(dash["notifications"])
        self.assertEqual(dash["notifications"][0]["severity"], "high")

    def test_admin_health(self):
        email, body = register()
        auth = headers(body["access_token"])
        self.assertEqual(client.get("/api/admin/health", headers=auth).status_code, 403)
        login(email, "wrong-password-1")
        with SessionLocal() as db:
            user = db.query(User).filter(User.email == email).first()
            user.role = "admin"
            db.commit()
        health = client.get("/api/admin/health", headers=auth)
        self.assertEqual(health.status_code, 200, health.text)
        data = health.json()
        self.assertTrue(data["database"]["ok"])
        self.assertIn("virustotal", data["providers_configured"])
        self.assertGreaterEqual(data["counts"]["users"], 1)
        self.assertGreaterEqual(data["failed_logins_24h"], 1)
        self.assertTrue(data["failed_logins_recent"])


class AnalyzerRound2Tests(unittest.TestCase):
    def test_sender_link_mismatch_and_attachment_refs(self):
        headers_text = (
            "From: Meezan Bank <alerts@meezanbank.example>\n"
            "Return-Path: <bounce@other.example>\n"
            "Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\n"
        )
        result = email_analysis(
            "Please open invoice.pdf.exe and login at https://evil.example/login now",
            headers_text,
        )
        findings = " | ".join(result["findings"])
        self.assertIn("Return-Path domain differs", findings)
        self.assertIn("do not match sender domain", findings)
        self.assertIn("invoice.pdf.exe", findings)
        self.assertEqual(result["metadata"]["sender_domain"], "meezanbank.example")
        self.assertIn("evil.example", result["metadata"]["link_domains"])
        self.assertTrue(result["metadata"]["attachment_refs"])


class MigrationRound2Tests(unittest.TestCase):
    def test_legacy_users_gain_round2_columns(self):
        from sqlalchemy import create_engine, inspect, text

        import app.db as db_module

        tmpdir = tempfile.mkdtemp(prefix="aegisnova-legacy-r2-")
        legacy_engine = create_engine(f"sqlite:///{tmpdir}/legacy.db")
        with legacy_engine.begin() as connection:
            connection.execute(text(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(254) UNIQUE, "
                "name VARCHAR(80), password_hash VARCHAR(255), role VARCHAR(10), "
                "created_at DATETIME)"))
            connection.execute(text(
                "INSERT INTO users (email, name, password_hash, role) "
                "VALUES ('legacy2@example.com', 'Legacy', 'x', 'user')"))
        original = db_module.engine
        db_module.engine = legacy_engine
        try:
            db_module.ensure_schema()
            db_module.ensure_schema()
        finally:
            db_module.engine = original
        columns = {c["name"] for c in inspect(legacy_engine).get_columns("users")}
        self.assertTrue(
            {"is_verified", "mfa_enabled", "mfa_secret", "mfa_pending_secret",
             "mfa_recovery_hashes"} <= columns)
        tables = set(inspect(legacy_engine).get_table_names())
        self.assertTrue({"auth_tokens", "learning_progress", "threat_intel_checks"} <= tables)
        with legacy_engine.connect() as connection:
            row = connection.execute(text(
                "SELECT is_verified, mfa_enabled FROM users "
                "WHERE email='legacy2@example.com'")).one()
        self.assertEqual(tuple(row), (1, 0))  # legacy = verified, MFA off
        legacy_engine.dispose()


class SmtpAndProductionTokenTests(unittest.TestCase):
    def test_reset_sends_email_and_production_hides_dev_token(self):
        email, _ = register()
        saved_env = settings.environment
        try:
            with mock.patch("app.main.send_email", return_value=True) as send:
                client.post("/api/auth/password-reset/request", json={"email": email})
            self.assertTrue(send.called)
            self.assertEqual(send.call_args[0][0], email)
            self.assertIn("/reset-password?token=", send.call_args[0][2])

            settings.environment = "production"
            prod = client.post("/api/auth/password-reset/request", json={"email": email})
            self.assertNotIn("dev_reset_token", prod.json())
        finally:
            settings.environment = saved_env


class ThreatIntelConfiguredTests(unittest.TestCase):
    def test_virustotal_verdict_parsed_from_provider_response(self):
        _, body = register()
        auth = headers(body["access_token"])
        saved = settings.virustotal_api_key
        settings.virustotal_api_key = "test-key-not-real"
        payload = {"data": {"attributes": {"last_analysis_stats": {
            "malicious": 3, "suspicious": 1, "harmless": 60}}}}
        try:
            with mock.patch("app.threat_intel._http_json", return_value=(200, payload)):
                lookup = client.post(
                    "/api/threat-intel/lookup",
                    json={"kind": "domain", "value": "bad.example.com"}, headers=auth)
            data = lookup.json()
            self.assertEqual(data["verdict"], "malicious")
            vt = [p for p in data["providers"] if p["provider"] == "virustotal"][0]
            self.assertEqual(vt["status"], "ok")
            self.assertNotIn("test-key-not-real", lookup.text)
        finally:
            settings.virustotal_api_key = saved


if __name__ == "__main__":
    unittest.main()
