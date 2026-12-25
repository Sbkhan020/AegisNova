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
_TIMEOUT = 8
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I
)
_HASH_RE = re.compile(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$", re.I)

PROVIDERS = ("virustotal", "urlhaus", "phishtank")


def validate_lookup(kind: str, value: str) -> str:
    """Return the normalised value or raise ValueError."""
    cleaned = value.strip()
    if kind == "domain":
        host = cleaned.lower().rstrip(".")
        # Accept a pasted URL for a domain lookup by extracting its host.
        if "://" in host:
            host = (urllib.parse.urlsplit(host).hostname or "").lower()
        if not _DOMAIN_RE.match(host):
            raise ValueError("Enter a valid domain, e.g. example.com")
        return host
    if kind == "hash":
        if not _HASH_RE.match(cleaned):
            raise ValueError("Enter an MD5, SHA-1 or SHA-256 hex hash")
        return cleaned.lower()
    if kind == "url":
        parts = urllib.parse.urlsplit(cleaned)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("Enter a valid HTTP or HTTPS URL")
        if parts.username or parts.password:
            raise ValueError("Remove credentials from the URL before lookup")
        return cleaned
    raise ValueError("kind must be domain, url or hash")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _result(provider, status, verdict=None, detail="", source=""):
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
        "source": source,
        "checked_at": _now(),
    }


def _http_json(url: str, headers: dict, data: bytes | None = None) -> tuple[int, dict]:
    request = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:
            return response.status, json.loads(response.read(1_000_000).decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read(200_000).decode("utf-8", "replace"))
        except Exception:
            return exc.code, {}


def _virustotal(kind: str, value: str) -> dict:
    source = "VirusTotal API v3"
    if not settings.virustotal_api_key.strip():
        return _result("virustotal", "unavailable", detail="VIRUSTOTAL_API_KEY is not configured", source=source)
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
        log.warning("VirusTotal lookup failed (%s)", type(exc).__name__)
        return _result("virustotal", "error", detail="Provider request failed or timed out", source=source)
    if status == 404:
        return _result("virustotal", "ok", "unknown",
                       "VirusTotal has no record for this indicator", source)
    if status != 200:
        return _result("virustotal", "error", detail=f"Provider returned HTTP {status}", source=source)
    stats = (
        payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        if isinstance(payload, dict) else {}
    )
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    verdict = "malicious" if malicious else "suspicious" if suspicious else (
        "clean" if harmless else "unknown")
    return _result(
        "virustotal", "ok", verdict,
        f"last_analysis_stats: malicious={malicious}, suspicious={suspicious}, harmless={harmless}",
        source,
    )


def _urlhaus(kind: str, value: str) -> dict:
    source = "URLhaus (abuse.ch) API"
    if not settings.urlhaus_auth_key.strip():
        return _result("urlhaus", "unavailable", detail="URLHAUS_AUTH_KEY is not configured", source=source)
    if kind == "url":
        endpoint, form = "url", {"url": value}
    elif kind == "domain":
        endpoint, form = "host", {"host": value}
    elif len(value) == 64:
        endpoint, form = "payload", {"sha256_hash": value}
    elif len(value) == 32:
        endpoint, form = "payload", {"md5_hash": value}
    else:
        return _result("urlhaus", "unsupported", detail="URLhaus payload lookup supports MD5/SHA-256", source=source)
    try:
        status, payload = _http_json(
            f"https://urlhaus-api.abuse.ch/v1/{endpoint}/",
            {"Auth-Key": settings.urlhaus_auth_key.strip(),
             "Content-Type": "application/x-www-form-urlencoded"},
            data=urllib.parse.urlencode(form).encode(),
        )
    except Exception as exc:
        log.warning("URLhaus lookup failed (%s)", type(exc).__name__)
        return _result("urlhaus", "error", detail="Provider request failed or timed out", source=source)
    if status != 200 or not isinstance(payload, dict):
        return _result("urlhaus", "error", detail=f"Provider returned HTTP {status}", source=source)
    query_status = str(payload.get("query_status", ""))
    if query_status == "ok":
        threat = payload.get("threat") or payload.get("signature") or "listed"
        return _result("urlhaus", "ok", "malicious", f"Listed in URLhaus ({threat})", source)
    if query_status in {"no_results", "invalid_url", "invalid_host", "invalid_hash"}:
        return _result("urlhaus", "ok", "unknown",
                       "Not listed in URLhaus (absence is not proof of safety)", source)
    return _result("urlhaus", "error", detail=f"Unexpected provider status: {query_status[:60]}", source=source)


def _phishtank(kind: str, value: str) -> dict:
    source = "PhishTank checkurl API"
    if kind == "hash":
        return _result("phishtank", "unsupported", detail="PhishTank checks URLs, not file hashes", source=source)
    if not settings.phishtank_api_key.strip():
        return _result("phishtank", "unavailable", detail="PHISHTANK_API_KEY is not configured", source=source)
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
        log.warning("PhishTank lookup failed (%s)", type(exc).__name__)
        return _result("phishtank", "error", detail="Provider request failed or timed out", source=source)
    results = payload.get("results", {}) if isinstance(payload, dict) else {}
    if status != 200 or not isinstance(results, dict) or "in_database" not in results:
        return _result("phishtank", "error", detail=f"Provider returned HTTP {status}", source=source)
    if results.get("in_database") and results.get("valid"):
        return _result("phishtank", "ok", "malicious",
                       "Verified phishing URL in PhishTank", source)
    if results.get("in_database"):
        return _result("phishtank", "ok", "suspicious",
                       "In PhishTank but not verified as phishing", source)
    return _result("phishtank", "ok", "unknown",
                   "Not in PhishTank (absence is not proof of safety)", source)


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
