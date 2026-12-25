"""Env-gated threat-intelligence lookups (VirusTotal / URLhaus / PhishTank).

SSRF posture: the user-supplied value is only ever sent *to* a fixed provider
API host as data (path segment / form field). It is never fetched directly,
so a lookup cannot be turned into a request against internal services.
Unconfigured providers report ``unavailable`` honestly; no verdict is ever
fabricated. Stdlib urllib only, short timeouts, keys never logged/returned.
"""

import base64
import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from .config import settings

log = logging.getLogger("aegisnova.threat_intel")

# Fixed official provider hosts. The indicator is only ever sent to these
# hosts as data; redirects are refused (see _NoRedirect) so a provider
# response can never bounce the request — with its API key header — to an
# arbitrary third-party host.
PROVIDER_INFO = {
    "virustotal": {
        "source": "VirusTotal API v3",
        "attribution": "Data provided by VirusTotal (virustotal.com); "
                       "verdicts aggregate its contributing engines.",
        "env_var": "VIRUSTOTAL_API_KEY",
    },
    "urlhaus": {
        "source": "URLhaus (abuse.ch) API",
        "attribution": "Data provided by URLhaus / abuse.ch (urlhaus.abuse.ch).",
        "env_var": "URLHAUS_AUTH_KEY",
    },
    "phishtank": {
        "source": "PhishTank checkurl API",
        "attribution": "Data provided by PhishTank (phishtank.com), a "
                       "community phishing-verification service.",
        "env_var": "PHISHTANK_API_KEY",
    },
}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: provider APIs answer directly; a 3xx is an error,
    never a reason to re-send the API key to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I
)
_HASH_RE = re.compile(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$", re.I)

PROVIDERS = ("virustotal", "urlhaus", "phishtank")


def validate_lookup(kind: str, value: str) -> str:
    """Return the normalised value or raise ValueError."""
    cleaned = value.strip()
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in cleaned) or " " in cleaned:
        raise ValueError("Value must not contain spaces or control characters")
    if kind == "domain":
        host = cleaned.lower().rstrip(".")
        # Accept a pasted URL for a domain lookup by extracting its host.
        if "://" in host:
            try:
                host = (urllib.parse.urlsplit(host).hostname or "").lower()
            except ValueError:
                raise ValueError("Enter a valid domain, e.g. example.com") from None
        # Internationalised domains are sent in punycode form.
        try:
            host = host.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            raise ValueError("Enter a valid domain, e.g. example.com") from None
        if not _DOMAIN_RE.match(host):
            raise ValueError("Enter a valid domain, e.g. example.com")
        return host
    if kind == "hash":
        if not _HASH_RE.match(cleaned):
            raise ValueError("Enter an MD5, SHA-1 or SHA-256 hex hash")
        return cleaned.lower()
    if kind == "url":
        if len(cleaned) > 2048:
            raise ValueError("URL is too long for lookup (max 2048 characters)")
        try:
            parts = urllib.parse.urlsplit(cleaned)
            _ = parts.port
        except ValueError:
            raise ValueError("Enter a valid HTTP or HTTPS URL") from None
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("Enter a valid HTTP or HTTPS URL")
        if parts.username or parts.password:
            raise ValueError("Remove credentials from the URL before lookup")
        # Fragments are client-side only; never send them to a provider.
        return urllib.parse.urlunsplit(
            (parts.scheme.lower(), parts.netloc, parts.path, parts.query, ""))
    raise ValueError("kind must be domain, url or hash")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _result(provider, status, verdict=None, detail="", source="",
            error_code=None, provider_timestamp=None):
    info = PROVIDER_INFO[provider]
    return {
        "provider": provider,
        "configured": bool(getattr(settings, {
            "virustotal": "virustotal_api_key",
            "urlhaus": "urlhaus_auth_key",
            "phishtank": "phishtank_api_key",
        }[provider]).strip()),
        "status": status,  # ok | unavailable | error | unsupported
        "available": status == "ok",
        "verdict": verdict,  # malicious | suspicious | clean | unknown | None
        "detail": detail,
        "source": source or info["source"],
        "attribution": info["attribution"],
        # Machine-readable failure class so clients can explain honestly:
        # not_configured | auth | rate_limited | provider_error |
        # timeout | network | bad_response | unsupported_kind | None
        "error_code": error_code,
        # When the provider last saw/analysed the indicator, if it reports
        # one; checked_at below is when *we* asked.
        "provider_timestamp": provider_timestamp,
        "checked_at": _now(),
    }


def _http_error_result(provider: str, status: int) -> dict:
    if status in {401, 403}:
        return _result(provider, "error", error_code="auth",
                       detail=f"Provider rejected the configured API key (HTTP {status}); "
                              "check the env var on the server")
    if status == 429:
        return _result(provider, "error", error_code="rate_limited",
                       detail="Provider rate limit reached (HTTP 429); try again later")
    if status >= 500:
        return _result(provider, "error", error_code="provider_error",
                       detail=f"Provider server error (HTTP {status})")
    return _result(provider, "error", error_code="provider_error",
                   detail=f"Provider returned HTTP {status}")


def _network_error_result(provider: str, exc: Exception) -> dict:
    log.warning("%s lookup failed (%s)", provider, type(exc).__name__)
    if isinstance(exc, (TimeoutError,)) or "timed out" in str(exc).lower():
        return _result(provider, "error", error_code="timeout",
                       detail="Provider request timed out")
    return _result(provider, "error", error_code="network",
                   detail="Provider request failed (network/DNS/TLS)")


def _http_json(url: str, headers: dict, data: bytes | None = None) -> tuple[int, dict]:
    request = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    try:
        with _OPENER.open(request, timeout=settings.threat_intel_timeout_seconds) as response:
            return response.status, json.loads(response.read(1_000_000).decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read(200_000).decode("utf-8", "replace"))
        except Exception:
            return exc.code, {}


def _virustotal(kind: str, value: str) -> dict:
    source = "VirusTotal API v3"
    if not settings.virustotal_api_key.strip():
        return _result("virustotal", "unavailable", error_code="not_configured",
                       detail="VIRUSTOTAL_API_KEY is not configured on the server", source=source)
    if kind == "domain":
        path = f"domains/{urllib.parse.quote(value, safe='')}"
    elif kind == "hash":
        path = f"files/{value}"
    else:
        url_id = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        path = f"urls/{url_id}"
    try:
        status, payload = _http_json(
            f"https://www.virustotal.com/api/v3/{path}",
            {"x-apikey": settings.virustotal_api_key.strip(), "Accept": "application/json"},
        )
    except Exception as exc:
        return _network_error_result("virustotal", exc)
    if status == 404:
        return _result("virustotal", "ok", "unknown",
                       "VirusTotal has no record for this indicator", source)
    if status != 200:
        return _http_error_result("virustotal", status)
    attributes = (
        payload.get("data", {}).get("attributes", {})
        if isinstance(payload, dict) else {}
    )
    if not isinstance(attributes, dict):
        return _result("virustotal", "error", error_code="bad_response",
                       detail="Provider returned an unexpected response shape")
    stats = attributes.get("last_analysis_stats") or {}
    try:
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
    except (TypeError, ValueError):
        return _result("virustotal", "error", error_code="bad_response",
                       detail="Provider returned non-numeric analysis stats")
    verdict = "malicious" if malicious else "suspicious" if suspicious else (
        "clean" if harmless else "unknown")
    provider_ts = None
    last_analysis = attributes.get("last_analysis_date")
    if isinstance(last_analysis, (int, float)) and last_analysis > 0:
        provider_ts = datetime.fromtimestamp(
            last_analysis, tz=timezone.utc).isoformat()
    detail = (f"last_analysis_stats: malicious={malicious}, suspicious={suspicious}, "
              f"harmless={harmless}, undetected={undetected}")
    if isinstance(attributes.get("reputation"), (int, float)):
        detail += f"; reputation={attributes['reputation']}"
    return _result("virustotal", "ok", verdict, detail, source,
                   provider_timestamp=provider_ts)


def _urlhaus(kind: str, value: str) -> dict:
    source = "URLhaus (abuse.ch) API"
    if not settings.urlhaus_auth_key.strip():
        return _result("urlhaus", "unavailable", error_code="not_configured",
                       detail="URLHAUS_AUTH_KEY is not configured on the server", source=source)
    if kind == "url":
        endpoint, form = "url", {"url": value}
    elif kind == "domain":
        endpoint, form = "host", {"host": value}
    elif len(value) == 64:
        endpoint, form = "payload", {"sha256_hash": value}
    elif len(value) == 32:
        endpoint, form = "payload", {"md5_hash": value}
    else:
        return _result("urlhaus", "unsupported", error_code="unsupported_kind",
                       detail="URLhaus payload lookup supports MD5/SHA-256 only", source=source)
    try:
        status, payload = _http_json(
            f"https://urlhaus-api.abuse.ch/v1/{endpoint}/",
            {"Auth-Key": settings.urlhaus_auth_key.strip(),
             "Content-Type": "application/x-www-form-urlencoded"},
            data=urllib.parse.urlencode(form).encode(),
        )
    except Exception as exc:
        return _network_error_result("urlhaus", exc)
    if status != 200:
        return _http_error_result("urlhaus", status)
    if not isinstance(payload, dict):
        return _result("urlhaus", "error", error_code="bad_response",
                       detail="Provider returned an unexpected response shape")
    query_status = str(payload.get("query_status", ""))
    if query_status == "ok":
        if kind == "domain":
            # Host lookup: payload carries the listed URLs for the host.
            urls = payload.get("urls") if isinstance(payload.get("urls"), list) else []
            online = sum(1 for item in urls
                         if isinstance(item, dict) and item.get("url_status") == "online")
            verdict = "malicious" if online else "suspicious"
            return _result(
                "urlhaus", "ok", verdict,
                f"Host has {len(urls)} URLhaus-listed URL(s), {online} currently online",
                source,
                provider_timestamp=str(payload.get("firstseen") or "") or None)
        threat = payload.get("threat") or payload.get("signature") or "listed"
        detail = f"Listed in URLhaus ({threat})"
        if payload.get("url_status"):
            detail += f"; url_status={payload['url_status']}"
        if isinstance(payload.get("tags"), list) and payload["tags"]:
            detail += "; tags=" + ",".join(str(tag)[:30] for tag in payload["tags"][:5])
        return _result(
            "urlhaus", "ok", "malicious", detail, source,
            provider_timestamp=str(
                payload.get("date_added") or payload.get("firstseen") or "") or None)
    if query_status in {"no_results"}:
        return _result("urlhaus", "ok", "unknown",
                       "Not listed in URLhaus (absence is not proof of safety)", source)
    if query_status in {"invalid_url", "invalid_host", "invalid_hash"}:
        return _result("urlhaus", "error", error_code="bad_response",
                       detail=f"Provider rejected the indicator ({query_status})")
    if query_status in {"http_post_expected", "unauthorized", "invalid_auth_key"}:
        return _result("urlhaus", "error", error_code="auth",
                       detail="Provider rejected the configured Auth-Key")
    return _result("urlhaus", "error", error_code="bad_response",
                   detail=f"Unexpected provider status: {query_status[:60]}")


def _phishtank(kind: str, value: str) -> dict:
    source = "PhishTank checkurl API"
    if kind == "hash":
        return _result("phishtank", "unsupported", error_code="unsupported_kind",
                       detail="PhishTank checks URLs/domains, not file hashes", source=source)
    if not settings.phishtank_api_key.strip():
        return _result("phishtank", "unavailable", error_code="not_configured",
                       detail="PHISHTANK_API_KEY is not configured on the server", source=source)
    url_value = value if kind == "url" else f"https://{value}/"
    try:
        status, payload = _http_json(
            "https://checkurl.phishtank.com/checkurl/",
            {"Content-Type": "application/x-www-form-urlencoded",
             "User-Agent": "AegisNova/1.1 (phishtank lookup)"},
            data=urllib.parse.urlencode(
                {"url": url_value, "format": "json", "app_key": settings.phishtank_api_key.strip()}
            ).encode(),
        )
    except Exception as exc:
        return _network_error_result("phishtank", exc)
    if status != 200:
        return _http_error_result("phishtank", status)
    results = payload.get("results", {}) if isinstance(payload, dict) else {}
    if not isinstance(results, dict) or "in_database" not in results:
        return _result("phishtank", "error", error_code="bad_response",
                       detail="Provider returned an unexpected response shape")
    scope_note = (" (domain root URL checked; specific paths may differ)"
                  if kind == "domain" else "")
    if results.get("in_database") and results.get("valid"):
        detail = "Verified phishing URL in PhishTank" + scope_note
        if results.get("phish_id"):
            detail += f"; phish_id={results['phish_id']}"
        if results.get("phish_detail_page"):
            detail += f"; detail: {str(results['phish_detail_page'])[:200]}"
        return _result("phishtank", "ok", "malicious", detail, source,
                       provider_timestamp=str(results.get("verified_at") or "") or None)
    if results.get("in_database"):
        return _result("phishtank", "ok", "suspicious",
                       "In PhishTank but not verified as phishing" + scope_note, source)
    return _result("phishtank", "ok", "unknown",
                   "Not in PhishTank (absence is not proof of safety)" + scope_note, source)


_LOOKUPS = {"virustotal": _virustotal, "urlhaus": _urlhaus, "phishtank": _phishtank}


def lookup(kind: str, value: str) -> dict:
    normalised = validate_lookup(kind, value)
    results = [_LOOKUPS[name](kind, normalised) for name in PROVIDERS]
    verdicts = [r["verdict"] for r in results if r["status"] == "ok" and r["verdict"]]
    if "malicious" in verdicts:
        overall = "malicious"
    elif "suspicious" in verdicts:
        overall = "suspicious"
    elif verdicts and all(v == "clean" for v in verdicts):
        overall = "clean"
    else:
        overall = "unknown"
    return {
        "kind": kind,
        # Echo domain/hash verbatim; URLs may carry sensitive query values,
        # so they are not echoed back or persisted.
        "value": normalised if kind != "url" else None,
        "verdict": overall,
        "available": any(r["status"] == "ok" for r in results),
        "providers": results,
        "checked_at": _now(),
        "note": "Provider data only; the indicator itself was never fetched. "
                "No provider result is not proof of safety.",
    }
