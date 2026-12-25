"""Nova assistant: real AI when configured, honest fallback otherwise.

If AI_API_KEY is configured, replies come from an OpenAI-compatible
/chat/completions endpoint (stdlib urllib, timeout, defensive system prompt)
and are labelled mode="ai" with the provider name. With no key — or on any
provider failure — the deterministic rule-based helper answers and the
response is labelled mode="fallback"; it never claims to be AI.
lesson_slug values match the frontend Learning Center lesson ids (phishing,
url, passwords, files); topics without a lesson return None.
"""

import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .config import settings
from .models import AssistantUsage, Scan, User

log = logging.getLogger("aegisnova.assistant")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so the API key/message are never re-sent to a
    different host than the operator-configured AI_BASE_URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)

_INTENTS: list[tuple[str, str | None, str]] = [
    (
        r"\b(phish\w*|fake emails?|scam (message|sms)|fraud message)\b",
        "phishing",
        "Phishing pehchanne ke liye: sender ka asal domain check karo (sirf display name nahi), "
        "urgent language aur OTP/password mangna red flag hai, aur link par tap karne se pehle "
        "asal URL dekho. Shaq ho to official app khud kholo, message ke link se nahi. "
        "Learning Center ka 'Phishing basics' lesson is par tafseel deta hai.",
    ),
    (
        r"\b(urls?|links?|website safe|domains?)\b",
        "url",
        "URL mein asal host woh hissa hai jo scheme ke baad pehle '/' se pehle aata hai; "
        "'@' se pehle wala hissa decoration hota hai. Lookalike domains (paypa1, rnicrosoft), "
        "raw IP address aur shortener links par khaas dhyaan do. AegisNova URL Analyzer "
        "link ko khole baghair uski structure check karta hai.",
    ),
    (
        r"\b(passwords?|otp|2fa|mfa|two.factor|passkeys?)\b",
        "passwords",
        "Har account ka alag lamba password rakho (password manager madad karta hai) aur jahan "
        "ho sake MFA on karo, authenticator app SMS se behtar hai. OTP kabhi kisi ko mat batao — "
        "bank bhi nahi mangta. Unexpected MFA prompts approve mat karo; woh isharah hai ke "
        "password kisi ke paas hai.",
    ),
    (
        r"\b(virus\w*|malware|files?|downloads?|attachments?|exe)\b",
        "files",
        "File ko File Hash Lab mein daal kar SHA-256 aur asal type check karo; extension jhoot "
        "bol sakti hai (invoice.pdf.exe asal mein program hai). Unknown sender ki executable ya "
        "macro wali file kabhi mat kholo, aur unexpected attachment ko alag channel se verify karo.",
    ),
    (
        r"\b(wifi|wi-fi|network|router)\b",
        None,
        "Router ka default admin password badlo, WPA2/WPA3 rakho aur firmware update rakho. "
        "Public Wi-Fi par banking avoid karo. AegisNova ka Network Scope tool sirf scope "
        "validate karta hai — woh koi packet nahi bhejta aur kisi device ko probe nahi karta.",
    ),
]

_SCAN_QUESTION = re.compile(
    r"\b(my (last|recent|latest) scan|mera scan|report samjhao|explain my|latest report|recent report)\b"
)


def _rule_based_reply(message: str, db: Session, user: User) -> dict:
    text = message.lower()
    if _SCAN_QUESTION.search(text):
        scan = (
            db.query(Scan)
            .filter(Scan.user_id == user.id)
            .order_by(Scan.created_at.desc(), Scan.id.desc())
            .first()
        )
        if scan:
            return {
                "mode": "fallback",
                "provider": None,
                "reply": (
                    f"Aapka last scan ({scan.scan_type}) score {scan.score}/100, risk {scan.risk} hai. "
                    "Ye heuristic indicator score hai, probability nahi. Findings report page par hain; "
                    "HIGH ho to link/file open na karein aur sender ko alag channel se verify karein."
                ),
                "lesson_slug": None,
            }
        return {
            "mode": "fallback",
            "provider": None,
            "reply": (
                "Abhi aapka koi saved scan nahi hai. Pehle URL, email, file ya network check "
                "chalayein, phir main usi report ko samjha sakta hoon."
            ),
            "lesson_slug": None,
        }
    for pattern, slug, reply in _INTENTS:
        if re.search(pattern, text):
            return {"mode": "fallback", "provider": None, "reply": reply, "lesson_slug": slug}
    return {
        "mode": "fallback",
        "provider": None,
        "lesson_slug": None,
        "reply": (
            "Main abhi rule-based fallback helper hoon — koi AI model connected nahi hai, aur aapka "
            "message kisi external service ko nahi bheja gaya. Phishing, URL/link safety, "
            "password/OTP, malware file, ya Wi-Fi safety par pooch sakte hain, "
            "'mera last scan' keh kar apni latest report samajh sakte hain, "
            "ya Learning Center ke lessons dekhein."
        ),
    }


_SYSTEM_PROMPT = (
    "You are Nova, the defensive cybersecurity assistant inside AegisNova. "
    "Help users understand phishing, scams, password/MFA safety, malware "
    "indicators and their own scan reports, in the language the user writes "
    "(English or Roman Urdu). Be concise and practical. Never provide "
    "instructions that facilitate hacking, malware, credential theft, "
    "phishing, or bypassing security controls; for such requests, briefly "
    "refuse and offer a defensive alternative. Never ask for passwords, OTPs "
    "or other secrets. Heuristic scan scores are indicators, not probabilities."
)


def _provider_name() -> str:
    if settings.ai_provider.strip():
        return settings.ai_provider.strip()
    host = urllib.parse.urlsplit(settings.ai_base_url).hostname or ""
    return host or "openai-compatible"


def _ai_reply(message: str, history: list[dict]) -> str | None:
    """Call the configured OpenAI-compatible endpoint; None on any failure.
    The API key is sent only to the operator-configured base URL and is
    never logged or returned."""
    base = settings.ai_base_url.strip().rstrip("/")
    parts = urllib.parse.urlsplit(base)
    if parts.scheme not in {"https", "http"} or not parts.hostname:
        log.warning("AI_BASE_URL is not a valid http(s) URL; using fallback")
        return None
    # Input budget: oldest history turns are dropped first so a client
    # cannot inflate provider cost with a huge transcript. The current
    # message (already schema-capped at 1000 chars) is always kept.
    budget = settings.ai_max_input_chars
    kept: list[dict] = []
    used = len(message)
    for turn in reversed(history[-20:]):
        if turn.get("role") not in {"user", "assistant"} or not turn.get("content"):
            continue
        content = str(turn["content"])[:1000]
        if used + len(content) > budget:
            break
        kept.append({"role": turn["role"], "content": content})
        used += len(content)
    kept.reverse()
    messages = [{"role": "system", "content": _SYSTEM_PROMPT}, *kept,
                {"role": "user", "content": message}]
    payload = json.dumps({
        "model": settings.ai_model.strip(),
        "messages": messages,
        "temperature": 0.4,
        "max_tokens": settings.ai_max_tokens,
    }).encode()
    request = urllib.request.Request(
        f"{base}/chat/completions",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {settings.ai_api_key.strip()}",
        },
        method="POST",
    )
    try:
        with _OPENER.open(request, timeout=settings.ai_timeout_seconds) as response:
            body = json.loads(response.read(1_000_000).decode("utf-8", "replace"))
    except Exception as exc:  # HTTP error, timeout, DNS, bad JSON: fall back
        log.warning("AI provider request failed (%s); using fallback", type(exc).__name__)
        return None
    try:
        content = body["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        log.warning("AI provider returned an unexpected shape; using fallback")
        return None
    if not isinstance(content, str) or not content.strip():
        return None
    return content.strip()[:8000]


def _reserve_ai_usage(db: Session, user: User) -> tuple[bool, int]:
    """Reserve one provider attempt against the per-user daily cap.

    Returns (allowed, used_today). Attempts count even if the provider
    then fails, so error retries cannot spend past the cap. The increment
    is a single conditional UPDATE, so concurrent workers cannot both
    slip past the limit. DB-backed: shared across workers."""
    limit = settings.ai_daily_request_limit
    today = datetime.now(timezone.utc).date().isoformat()
    if limit <= 0:
        return False, 0
    exists = (
        db.query(AssistantUsage.id)
        .filter(AssistantUsage.user_id == user.id,
                AssistantUsage.usage_date == today)
        .first()
    )
    if exists is None:
        db.add(AssistantUsage(user_id=user.id, usage_date=today, request_count=0))
        try:
            db.commit()
        except IntegrityError:  # concurrent first-use created the row
            db.rollback()
    result = db.execute(
        update(AssistantUsage)
        .where(AssistantUsage.user_id == user.id,
               AssistantUsage.usage_date == today,
               AssistantUsage.request_count < limit)
        .values(request_count=AssistantUsage.request_count + 1)
    )
    db.commit()
    row = (
        db.query(AssistantUsage.request_count)
        .filter(AssistantUsage.user_id == user.id,
                AssistantUsage.usage_date == today)
        .first()
    )
    used = int(row[0]) if row else 0
    return bool(result.rowcount), used


def assistant_reply(message: str, db: Session, user: User, history: list[dict] | None = None) -> dict:
    """mode="ai" only when a configured provider actually answered;
    otherwise the rule-based helper answers with mode="fallback" and an
    honest fallback_reason (not_configured | daily_limit | provider_error).
    The API key lives only in backend env and is never returned."""
    if not settings.ai_configured:
        result = _rule_based_reply(message, db, user)
        result["fallback_reason"] = "not_configured"
        return result
    allowed, used = _reserve_ai_usage(db, user)
    usage = {"ai_requests_today": used,
             "ai_daily_limit": settings.ai_daily_request_limit}
    if not allowed:
        result = _rule_based_reply(message, db, user)
        result["fallback_reason"] = "daily_limit"
        result["usage"] = usage
        return result
    reply = _ai_reply(message, history or [])
    if reply:
        return {
            "reply": reply,
            "mode": "ai",
            "provider": _provider_name(),
            "lesson_slug": None,
            "fallback_reason": None,
            "usage": usage,
        }
    result = _rule_based_reply(message, db, user)
    result["fallback_reason"] = "provider_error"
    result["usage"] = usage
    return result
