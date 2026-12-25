"""Round-3 tests: analyzers (URL/email/file), Nova AI limits/validation,
threat-intel error/attribution handling. No real provider is ever called:
provider HTTP is mocked, and unconfigured providers must stay honest."""

import hashlib
import io
import itertools
import json
import unittest
import zipfile
from unittest import mock

from fastapi.testclient import TestClient
from pydantic import ValidationError

from app import threat_intel
from app.analyzers import email_analysis, file_analysis, url_analysis
from app.config import Settings, settings
from app.main import app

client = TestClient(app)
_counter = itertools.count(1)
PASSWORD = "correct-horse-battery-staple-42"


def register():
    email = f"r3user{next(_counter)}@example.com"
    response = client.post(
        "/api/auth/register",
        json={"name": "Round Three", "email": email, "password": PASSWORD},
    )
    assert response.status_code == 200, response.text
    return email, response.json()


def headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


class UrlRound3Tests(unittest.TestCase):
    def test_normal_url_low_and_normalised(self):
        result = url_analysis("HTTPS://Example.COM.:443/docs/page")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["metadata"]["normalized_url"],
                         "https://example.com/docs/page")
        self.assertEqual(result["metadata"]["registrable_domain_approx"],
                         "example.com")
        self.assertFalse(result["metadata"]["threat_intel"]["checked"])

    def test_homograph_unicode_and_punycode(self):
        unicode_host = url_analysis("https://p\u0430ypal.com/login")  # Cyrillic а
        findings = " | ".join(unicode_host["findings"])
        self.assertIn("Mixed-script", findings)
        self.assertIn("imitates 'paypal'", findings)
        self.assertTrue(unicode_host["metadata"]["normalized_url"]
                        .startswith("https://xn--"))
        puny = url_analysis("https://xn--pypal-4ve.com/login")
        self.assertIn("Punycode hostname", " | ".join(puny["findings"]))
        self.assertIn("p\u0430ypal.com", puny["metadata"]["decoded_host"])

    def test_obfuscated_ip_forms(self):
        for url in ("http://0x7f.1/admin", "http://2130706433/admin",
                    "http://0177.0.0.1/admin", "http://127.1/admin"):
            result = url_analysis(url)
            self.assertTrue(result["metadata"]["is_ip"], url)
            self.assertIn("Obfuscated IP", " | ".join(result["findings"]), url)
            self.assertIn("private/reserved", " | ".join(result["findings"]), url)

    def test_path_and_query_signals(self):
        redirect = url_analysis(
            "https://example.com/go?next=https://evil.example/login")
        self.assertIn("Redirect parameter", " | ".join(redirect["findings"]))
        download = url_analysis("https://example.com/files/setup.exe")
        self.assertIn("executable download", " | ".join(download["findings"]))
        brand_path = url_analysis("https://example.com/paypal/login")
        self.assertIn("appears in the URL path", " | ".join(brand_path["findings"]))
        double = url_analysis("https://example.com/%252e%252e/admin")
        self.assertIn("Double percent-encoding", " | ".join(double["findings"]))

    def test_finding_details_explain_score(self):
        result = url_analysis("https://paypa1.com/login")
        self.assertTrue(result["finding_details"])
        for detail in result["finding_details"]:
            self.assertIn(detail["finding"], result["findings"])
            self.assertGreater(detail["weight"], 0)
            self.assertTrue(detail["category"])
        self.assertGreaterEqual(
            sum(d["weight"] for d in result["finding_details"]), result["score"])

    def test_backslash_authority_rejected_or_flagged(self):
        result = url_analysis("https://example.com\\@evil.example/login")
        self.assertIn("Backslash", " | ".join(result["findings"]))


class EmailRound3Tests(unittest.TestCase):
    NORMAL_HEADERS = (
        "From: Sara Khan <sara@example.com>\n"
        "Authentication-Results: mx.example; spf=pass dkim=pass dmarc=pass\n"
    )

    def test_normal_email_is_low_risk(self):
        result = email_analysis(
            "Hi team, meeting tomorrow at 10. Agenda: https://example.com/agenda "
            "Please review notes.pdf before then. Thanks, Sara",
            self.NORMAL_HEADERS,
        )
        self.assertEqual(result["score"], 0, result["findings"])
        self.assertEqual(result["metadata"]["auth_results"],
                         {"spf": "pass", "dkim": "pass", "dmarc": "pass"})
        self.assertFalse(result["metadata"]["threat_intel"]["checked"])

    def test_suspicious_email_is_high_risk_and_explainable(self):
        result = email_analysis(
            'Dear customer, URGENT final notice: your account will be closed '
            'within 24 hours. Verify your account password, otp batao, do not '
            'tell anyone, pay with gift card. '
            '<a href="https://paypa1.example/login">www.paypal.com</a> '
            'open invoice.pdf.exe and login.html',
            "From: PayPal Support <alerts@paypa1.example>\n"
            "Reply-To: help@other.example\n"
            "Authentication-Results: mx.example; spf=fail dkim=fail dmarc=fail\n",
        )
        self.assertEqual(result["risk"], "HIGH")
        findings = " | ".join(result["findings"])
        for expected in ("Link text shows paypal.com", "Sender domain imitates",
                         "SPF check failed", "hides an executable",
                         "HTML/SVG attachment", "Secrecy pressure",
                         "Unusual payment method"):
            self.assertIn(expected, findings)
        categories = {d["category"] for d in result["finding_details"]}
        self.assertTrue({"sender", "link", "attachment", "language"} <= categories)

    def test_defanged_and_www_links_inspected(self):
        result = email_analysis(
            "Please check hxxps://evil[.]example/login and "
            "www.paypa1.example/verify today, this is important")
        self.assertIn("Defanged link", " | ".join(result["findings"]))
        self.assertIn("https://evil.example/login", result["metadata"]["links"])

    def test_freemail_official_display_name_and_missing_auth(self):
        result = email_analysis(
            "Your statement is ready to view online now please.",
            "From: Meezan Bank Security <alerts@gmail.com>\n",
        )
        findings = " | ".join(result["findings"])
        self.assertIn("free-mail domain", findings)
        self.assertIn("No Authentication-Results", findings)
        self.assertEqual(result["metadata"]["auth_results"]["spf"], "not_reported")

    def test_email_scan_saved_to_history_with_details(self):
        _, body = register()
        auth = headers(body["access_token"])
        scan = client.post(
            "/api/scans/email",
            json={"content": "Urgent: verify your account password immediately, "
                             "otp batao, account band ho jaye ga",
                  "headers": self.NORMAL_HEADERS},
            headers=auth,
        )
        self.assertEqual(scan.status_code, 200, scan.text)
        self.assertTrue(scan.json()["finding_details"])
        history = client.get("/api/scans", headers=auth).json()
        self.assertEqual(history[0]["id"], scan.json()["id"])
        self.assertEqual(history[0]["type"], "email")
        detail = client.get(f"/api/scans/{scan.json()['id']}", headers=auth).json()
        self.assertTrue(detail["finding_details"])


class FileRound3Tests(unittest.TestCase):
    def test_html_phishing_page_and_bidi_filename(self):
        page = file_analysis(
            b'<html><form><input type="password"></form><script>x()</script>',
            "login.html")
        self.assertIn("credential form", " | ".join(page["findings"]))
        self.assertEqual(page["metadata"]["detected_type"], "HTML/SVG document")
        spoofed = file_analysis(b"MZ" + b"\x00" * 50, "invoice\u202efdp.exe")
        self.assertIn("bidirectional-override", " | ".join(spoofed["findings"]))

    def test_archive_traversal_and_external_relationship(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("../evil.exe", b"MZ")
            archive.writestr(
                "word/_rels/document.xml.rels",
                '<Relationship TargetMode="External" '
                'Target="https://evil.example/template.dotm"/>')
        result = file_analysis(buffer.getvalue(), "report.docx")
        findings = " | ".join(result["findings"])
        self.assertIn("path traversal", findings)
        self.assertIn("external template", findings)
        self.assertEqual(result["metadata"]["archive_entries"], 2)
        self.assertFalse(result["metadata"]["hash_reputation"]["checked"])

    def test_hash_reputation_is_opt_in_only(self):
        _, body = register()
        auth = headers(body["access_token"])
        payload = b"hello aegisnova"
        digest = hashlib.sha256(payload).hexdigest()
        fake = {
            "kind": "hash", "value": digest, "verdict": "unknown",
            "available": False, "checked_at": "2026-12-25T00:00:00+00:00",
            "providers": [{
                "provider": "virustotal", "status": "unavailable",
                "verdict": None, "detail": "not configured",
                "source": "VirusTotal API v3", "attribution": "VirusTotal",
                "error_code": "not_configured", "provider_timestamp": None,
                "checked_at": "2026-12-25T00:00:00+00:00",
                "configured": False, "available": False,
            }],
            "note": "test",
        }
        with mock.patch("app.main.threat_intel.lookup", return_value=fake) as lookup:
            default = client.post(
                "/api/scans/file",
                files={"file": ("note.txt", payload, "text/plain")}, headers=auth)
            self.assertEqual(default.status_code, 200, default.text)
            lookup.assert_not_called()  # nothing leaves without consent
            self.assertFalse(
                default.json()["metadata"]["hash_reputation"]["checked"])

            opted = client.post(
                "/api/scans/file",
                files={"file": ("note.txt", payload, "text/plain")},
                data={"check_reputation": "true"}, headers=auth)
            self.assertEqual(opted.status_code, 200, opted.text)
            # Only the hash is sent — never the file or its name.
            lookup.assert_called_once_with("hash", digest)
            reputation = opted.json()["metadata"]["hash_reputation"]
            self.assertTrue(reputation["checked"])
            self.assertEqual(reputation["providers"][0]["provider"], "virustotal")

        scan_id = opted.json()["id"]
        report = client.get(f"/api/scans/{scan_id}/report.json", headers=auth)
        self.assertTrue(report.json()["scan"]["metadata"]
                        ["hash_reputation"]["checked"])
        pdf = client.get(f"/api/scans/{scan_id}/report.pdf", headers=auth)
        self.assertTrue(pdf.content.startswith(b"%PDF-"))
        self.assertIn(b"hash_reputation", pdf.content)


class AssistantRound3Tests(unittest.TestCase):
    def setUp(self):
        self._saved = (settings.ai_api_key, settings.ai_provider,
                       settings.ai_model, settings.ai_base_url,
                       settings.ai_daily_request_limit, settings.ai_max_tokens,
                       settings.ai_max_input_chars)

    def tearDown(self):
        (settings.ai_api_key, settings.ai_provider, settings.ai_model,
         settings.ai_base_url, settings.ai_daily_request_limit,
         settings.ai_max_tokens, settings.ai_max_input_chars) = self._saved

    def _configure(self, limit=50):
        settings.ai_api_key = "test-key-not-real"
        settings.ai_provider = "test-provider"
        settings.ai_model = "test-model"
        settings.ai_base_url = "https://ai.example.test/v1"
        settings.ai_daily_request_limit = limit

    @staticmethod
    def _fake_open(captured):
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _limit=-1):
                return json.dumps(
                    {"choices": [{"message": {"content": "AI jawab."}}]}).encode()

        def fake(request, timeout=None):
            captured["payload"] = json.loads(request.data.decode())
            return FakeResponse()

        return fake

    def test_config_validation_rejects_cleartext_and_credentialed_base(self):
        base = {"secret_key": "test-only-secret-key-for-pytest-0123456789abcdef",
                "ai_api_key": "test-key-not-real"}
        with self.assertRaises(ValidationError):
            Settings(**base, ai_base_url="http://ai.example.test/v1")
        with self.assertRaises(ValidationError):
            Settings(**base, ai_base_url="https://user:pass@ai.example.test/v1")
        # Loopback plain HTTP (local model server) is allowed.
        Settings(**base, ai_base_url="http://127.0.0.1:11434/v1")

    def test_daily_limit_and_usage_and_max_tokens(self):
        _, body = register()
        auth = headers(body["access_token"])
        self._configure(limit=1)
        settings.ai_max_tokens = 123
        captured = {}
        with mock.patch("app.assistant._OPENER.open", self._fake_open(captured)):
            first = client.post("/api/assistant",
                                json={"message": "phishing kya hai?"}, headers=auth)
            second = client.post("/api/assistant",
                                 json={"message": "phishing kya hai?"}, headers=auth)
        self.assertEqual(first.json()["mode"], "ai")
        self.assertEqual(first.json()["usage"],
                         {"ai_requests_today": 1, "ai_daily_limit": 1})
        self.assertEqual(captured["payload"]["max_tokens"], 123)
        self.assertEqual(second.json()["mode"], "fallback")
        self.assertEqual(second.json()["fallback_reason"], "daily_limit")
        self.assertNotIn("test-key-not-real", first.text + second.text)

    def test_input_budget_drops_oldest_history(self):
        _, body = register()
        auth = headers(body["access_token"])
        self._configure()
        settings.ai_max_input_chars = 500
        captured = {}
        history = [{"role": "user", "content": "x" * 400},
                   {"role": "assistant", "content": "y" * 400}]
        with mock.patch("app.assistant._OPENER.open", self._fake_open(captured)):
            reply = client.post(
                "/api/assistant",
                json={"message": "phishing?", "history": history}, headers=auth)
        self.assertEqual(reply.json()["mode"], "ai")
        sent = captured["payload"]["messages"]
        # Oldest turn dropped; newest kept within the budget.
        self.assertEqual([m["role"] for m in sent],
                         ["system", "assistant", "user"])
        self.assertNotIn("x" * 400, [m["content"] for m in sent])

    def test_not_configured_fallback_reason_and_blank_rejected(self):
        _, body = register()
        auth = headers(body["access_token"])
        settings.ai_api_key = ""
        reply = client.post("/api/assistant",
                            json={"message": "phishing?"}, headers=auth)
        self.assertEqual(reply.json()["mode"], "fallback")
        self.assertEqual(reply.json()["fallback_reason"], "not_configured")
        blank = client.post("/api/assistant",
                            json={"message": "   "}, headers=auth)
        self.assertEqual(blank.status_code, 422)


class ThreatIntelRound3Tests(unittest.TestCase):
    def setUp(self):
        self._saved = (settings.virustotal_api_key, settings.urlhaus_auth_key,
                       settings.phishtank_api_key)
        settings.virustotal_api_key = "test-key-not-real"
        settings.urlhaus_auth_key = "test-key-not-real"
        settings.phishtank_api_key = "test-key-not-real"

    def tearDown(self):
        (settings.virustotal_api_key, settings.urlhaus_auth_key,
         settings.phishtank_api_key) = self._saved

    def test_validation_idna_fragment_and_controls(self):
        self.assertEqual(threat_intel.validate_lookup("domain", "münchen.example"),
                         "xn--mnchen-3ya.example")
        self.assertEqual(
            threat_intel.validate_lookup("url", "https://example.com/a#frag"),
            "https://example.com/a")
        with self.assertRaises(ValueError):
            threat_intel.validate_lookup("domain", "bad domain.example")
        with self.assertRaises(ValueError):
            threat_intel.validate_lookup("url", "https://user:pass@example.com/")

    def test_error_codes_and_attribution(self):
        def fake(url, headers, data=None):
            if "virustotal" in url:
                return 429, {}
            if "urlhaus" in url:
                return 401, {}
            return 503, {}

        with mock.patch.object(threat_intel, "_http_json", fake):
            result = threat_intel.lookup("domain", "bad.example.com")
        by_provider = {p["provider"]: p for p in result["providers"]}
        self.assertEqual(by_provider["virustotal"]["error_code"], "rate_limited")
        self.assertEqual(by_provider["urlhaus"]["error_code"], "auth")
        self.assertEqual(by_provider["phishtank"]["error_code"], "provider_error")
        for provider in result["providers"]:
            self.assertTrue(provider["attribution"])
            self.assertTrue(provider["checked_at"])
            self.assertEqual(provider["status"], "error")
        self.assertEqual(result["verdict"], "unknown")
        self.assertFalse(result["available"])

    def test_timeout_error_code(self):
        with mock.patch.object(threat_intel, "_http_json",
                               side_effect=TimeoutError("timed out")):
            result = threat_intel.lookup("hash", "a" * 64)
        codes = {p["provider"]: p["error_code"] for p in result["providers"]}
        self.assertEqual(codes["virustotal"], "timeout")
        self.assertEqual(codes["phishtank"], "unsupported_kind")

    def test_urlhaus_host_and_phishtank_detail_and_vt_timestamp(self):
        def fake(url, headers, data=None):
            if "virustotal" in url:
                return 200, {"data": {"attributes": {
                    "last_analysis_stats": {"malicious": 2, "suspicious": 0,
                                            "harmless": 50, "undetected": 10},
                    "last_analysis_date": 1767225600, "reputation": -5}}}
            if "urlhaus" in url:
                return 200, {"query_status": "ok", "urls": [
                    {"url_status": "online"}, {"url_status": "offline"}]}
            return 200, {"results": {"in_database": True, "valid": True,
                                     "phish_id": 42,
                                     "phish_detail_page":
                                         "https://phishtank.com/phish_detail.php?phish_id=42"}}

        with mock.patch.object(threat_intel, "_http_json", fake):
            result = threat_intel.lookup("domain", "bad.example.com")
        by_provider = {p["provider"]: p for p in result["providers"]}
        self.assertEqual(result["verdict"], "malicious")
        self.assertIn("2 URLhaus-listed", by_provider["urlhaus"]["detail"])
        self.assertIn("phish_id=42", by_provider["phishtank"]["detail"])
        self.assertTrue(by_provider["virustotal"]["provider_timestamp"]
                        .startswith("2026-01-01"))

    def test_status_endpoint_shape_and_no_probe(self):
        _, body = register()
        auth = headers(body["access_token"])
        with mock.patch.object(threat_intel, "_http_json",
                               side_effect=AssertionError("must not probe")):
            status = client.get("/api/threat-intel/status", headers=auth)
        self.assertEqual(status.status_code, 200)
        vt = status.json()["providers"]["virustotal"]
        self.assertTrue(vt["configured"])
        self.assertEqual(vt["status"], "configured")
        self.assertEqual(vt["env_var"], "VIRUSTOTAL_API_KEY")
        self.assertTrue(vt["attribution"])
        self.assertNotIn("test-key-not-real", status.text)

    def test_redirects_refused(self):
        handler = threat_intel._NoRedirect()
        self.assertIsNone(handler.redirect_request(
            None, None, 302, "Found", {}, "https://evil.example/"))


if __name__ == "__main__":
    unittest.main()
