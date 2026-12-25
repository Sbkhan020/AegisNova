"""Deterministic, offline heuristic analyzers.

No analyzer in this module ever makes a network request: URLs and email links
are inspected structurally only, files are hashed/inspected in memory, and the
network tool validates scope syntax without sending packets. That keeps the
SSRF / port-scan abuse surface at zero by design. If live fetching is ever
added it needs a dedicated SSRF guard (resolve, reject non-global addresses,
re-validate every redirect, cap time/size) — see SECURITY.md / backend review.
Redirect-chain and TLS-certificate inspection are therefore deliberately NOT
implemented: following a user URL (even with checks) is an SSRF surface this
offline design avoids. Threat-intel lookups (app/threat_intel.py) send the
indicator to fixed provider APIs instead of fetching it.
"""

import hashlib
import io
import ipaddress
import math
import mimetypes
import re
import unicodedata
import zipfile
from collections import Counter
from email.parser import Parser
from email.utils import parseaddr
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

SUSPICIOUS_TLDS = {"zip", "mov", "top", "click", "work", "country", "gq", "tk", "ml", "cf", "ga"}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly", "is.gd",
    "shorturl.at", "ow.ly", "buff.ly", "rebrand.ly", "bl.ink", "short.io",
}
BRANDS = [
    "paypal", "google", "microsoft", "apple", "amazon", "facebook", "instagram",
    "whatsapp", "netflix", "binance", "jazzcash", "easypaisa", "meezan",
    "hbl", "ubl", "alliedbank", "statebank",
]
SENSITIVE_PARAMS = {
    "password", "passwd", "pwd", "token", "otp", "pin", "secret", "api_key",
    "apikey", "access_token", "auth", "session", "credential", "credentials",
}
_DIGIT_LOOKALIKES = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


def risk_level(score: int) -> str:
    return "HIGH" if score >= 60 else "MEDIUM" if score >= 25 else "LOW"


def _category(finding: str) -> str:
    lowered = finding.lower()
    for category, keywords in (
        ("sender", ("sender", "reply-to", "return-path", "display name", "spf", "dkim",
                    "dmarc", "authentication", "message-id", "from header")),
        ("link", ("link", "url", "domain", "hostname", "subdomain", "shortener", "redirect",
                  "punycode", "homograph", "tld", "port", "https", "ip address", "userinfo",
                  "query", "path", "download")),
        ("attachment", ("attachment", "archive", "macro", "executable", "extension",
                        "entropy", "shebang", "pdf", "script", "signature", "filename",
                        "zip", "content")),
        ("language", ("urgent", "credential", "password", "otp", "prize", "lure", "greeting",
                      "secrecy", "payment", "threatening", "pressure")),
    ):
        if any(keyword in lowered for keyword in keywords):
            return category
    return "general"


def _result(kind, subject, score, findings, summary, metadata=None, flags=None):
    """findings stays a list of strings (existing clients); finding_details
    adds the explainable layer: each finding with its score weight and
    category, so a user can see *why* the score is what it is. Weights may
    sum above 100; the score itself is capped."""
    score = max(0, min(100, int(score)))
    details = [
        {"finding": finding, "weight": int(weight), "category": _category(finding)}
        for finding, weight in (flags or [])
    ]
    return {
        "type": kind,
        "subject": subject[:500],
        "score": score,
        "risk": risk_level(score),
        "findings": findings or ["No configured heuristic matched"],
        "finding_details": details,
        "summary": summary,
        "metadata": metadata or {},
    }


# --------------------------------------------------------------------------- URL

def _levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 99
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]



# Cyrillic/Greek letters that visually impersonate Latin ones (homograph
# skeleton). Deliberately small and explicit; not a full UTS#39 table.
_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u04bb": "h", "\u0501": "d", "\u043a": "k", "\u043c": "m", "\u043d": "h",
    "\u0442": "t", "\u0432": "b", "\u03b1": "a", "\u03b5": "e", "\u03b9": "i",
    "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
    "\u03c5": "u", "\u03c7": "x", "\u03c9": "w",
})


def _skeleton(text: str) -> str:
    """Visual skeleton of a label: confusables/digit lookalikes folded to
    Latin, hyphens removed. 'rn'->'m' needs a pre-pass (str.translate is
    single-character), so it is handled before translation."""
    folded = text.lower().replace("rn", "m")
    return folded.translate(_CONFUSABLES).translate(_DIGIT_LOOKALIKES).replace("-", "")


def _decode_host(host: str) -> str:
    """Best-effort IDNA decode for display (xn-- labels -> Unicode)."""
    labels = []
    for label in host.split("."):
        if label.lower().startswith("xn--"):
            try:
                labels.append(label.encode("ascii").decode("idna"))
                continue
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def _encode_host(host: str) -> str:
    """IDNA-encode a Unicode host to its punycode form (normalisation)."""
    try:
        return host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return host


def _mixed_script(label: str) -> bool:
    scripts = set()
    for char in label:
        if char.isalpha():
            name = unicodedata.name(char, "")
            for script in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"):
                if name.startswith(script):
                    scripts.add(script)
    return len(scripts) > 1


def _obfuscated_ipv4(host: str):
    """Parse inet_aton-style IPv4 spellings (2130706433, 0x7f000001,
    0177.0.0.1, 127.1, 0x7f.1) without any DNS/network access.

    Returns an IPv4Address for a non-canonical spelling, else None. The
    canonical dotted-decimal form is handled by ipaddress directly."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values = []
    for part in parts:
        try:
            if re.fullmatch(r"0x[0-9a-f]+", part):
                values.append(int(part, 16))
            elif re.fullmatch(r"0[0-7]+", part):
                values.append(int(part, 8))
            elif re.fullmatch(r"\d+", part):
                values.append(int(part, 10))
            else:
                return None
        except ValueError:
            return None
    if len(parts) == 4 and all(re.fullmatch(r"(0|[1-9]\d*)", part) for part in parts):
        return None  # canonical form; ipaddress already judged it
    # inet_aton: leading parts are single bytes, the last part fills the rest.
    if any(value > 255 for value in values[:-1]):
        return None
    remaining = 4 - (len(values) - 1)
    if values[-1] >= 256 ** remaining:
        return None
    packed = bytes(values[:-1]) + values[-1].to_bytes(remaining, "big")
    return ipaddress.IPv4Address(packed)


def _registrable_domain(host: str) -> str:
    """Approximate registrable domain (last two labels).

    No public-suffix list is bundled, so multi-part suffixes such as
    example.co.uk report co.uk; this is labelled approximate in metadata."""
    labels = [label for label in host.split(".") if label]
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def redact_url(candidate: str) -> str:
    """Strip credentials, fragment and sensitive query values before the URL is
    returned or persisted (a submitted ?token=... must not live in the DB)."""
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return "[malformed URL redacted]"
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):  # IPv6 literal
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = host + (f":{port}" if port else "")
    query = [
        (key, "REDACTED" if key.lower() in SENSITIVE_PARAMS else value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
    ]
    return urlunsplit((parts.scheme, netloc, parts.path, urlencode(query), ""))


def url_analysis(raw: str):
    candidate = raw.strip()
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in candidate):
        raise ValueError("Enter a valid HTTP or HTTPS URL")
    if "://" not in candidate:
        candidate = "https://" + candidate
    if any(c.isspace() for c in candidate):
        raise ValueError("Enter a valid HTTP or HTTPS URL")
    # Backslashes in the authority are a parser-confusion trick
    # (https:\\evil.example or https://good.example\ @evil.example).
    authority = candidate.split("://", 1)[1].split("/", 1)[0]
    parts = urlsplit(candidate)
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("Enter a valid HTTP or HTTPS URL") from None
    scheme = parts.scheme.lower()
    host = parts.hostname.lower().rstrip(".")
    decoded_host = _decode_host(host)
    encoded_host = _encode_host(host)

    flags: list[tuple[str, int]] = []
    if "\\" in authority:
        flags.append(("Backslash in URL authority (parser-confusion trick)", 25))
    if "%" in host:
        flags.append(("Percent-encoded hostname", 25))

    if parts.username or parts.password:
        # Real userinfo (https://bank.example@evil.test/) — an "@" in the path
        # or query is harmless and is no longer flagged.
        flags.append(("URL embeds credentials (userinfo) — classic phishing trick", 35))

    ip = None
    obfuscated_ip = None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        obfuscated_ip = _obfuscated_ipv4(host)
    effective_ip = ip or obfuscated_ip
    if obfuscated_ip is not None:
        flags.append((
            f"Obfuscated IP address used as hostname (decodes to {obfuscated_ip})", 35))
    if effective_ip is not None:
        if ip is not None:
            flags.append(("IP address used as hostname", 25))
        if (effective_ip.is_private or effective_ip.is_loopback
                or effective_ip.is_reserved or effective_ip.is_link_local):
            flags.append(("Hostname is a private/reserved IP address", 30))
    else:
        labels = [label for label in host.split(".") if label]
        decoded_labels = decoded_host.split(".")
        if ".." in host or host.startswith("."):
            flags.append(("Malformed hostname (empty label)", 15))
        if "_" in host:
            flags.append(("Underscore in hostname (not valid in DNS names)", 15))
        if any(label.startswith("-") or label.endswith("-") for label in labels):
            flags.append(("Hostname label starts or ends with a hyphen", 10))
        if "xn--" in host:
            flags.append((
                f"Punycode hostname (possible homograph impersonation): {decoded_host}", 25))
        if any(ord(c) > 127 for c in decoded_host):
            if any(_mixed_script(label) for label in decoded_labels):
                flags.append((
                    "Mixed-script hostname label (homograph impersonation risk)", 35))
            elif "xn--" not in host:
                flags.append(("Non-ASCII (internationalised) hostname", 15))
        if len(labels) >= 5:
            flags.append(("Unusually many subdomains", 15))
        if labels and labels[-1] in SUSPICIOUS_TLDS:
            flags.append(("Non-standard or commonly abused TLD", 15))
        if len(host) > 50:
            flags.append(("Unusually long hostname", 10))
        subdomain_words = {"secure", "login", "verify", "account", "signin", "update"}
        if any(word in label for label in labels[:-2] for word in subdomain_words):
            flags.append(("Trust words (secure/login/verify) used in a subdomain", 10))
        if labels:
            registrable = labels[-2] if len(labels) >= 2 else labels[0]
            decoded_registrable = (
                decoded_labels[-2] if len(decoded_labels) >= 2 else decoded_host)
            skeleton = _skeleton(decoded_registrable)
            for brand in BRANDS:
                if registrable == brand or decoded_registrable == brand:
                    continue
                if skeleton == brand:
                    flags.append((f"Domain imitates '{brand}' with lookalike characters", 40))
                    break
                threshold = 1 if len(brand) < 8 else 2
                if len(brand) >= 5 and _levenshtein(
                        registrable.replace("-", ""), brand) <= threshold:
                    flags.append((f"Domain resembles '{brand}' (possible impersonation)", 40))
                    break
                if brand in labels[:-2] or brand in decoded_labels[:-2]:
                    flags.append((
                        f"Brand name '{brand}' used as a subdomain of another domain", 35))
                    break
            if registrable.count("-") >= 2:
                flags.append(("Many hyphens in domain name", 10))

    if host in SHORTENERS or encoded_host in SHORTENERS:
        flags.append(("URL shortener hides the real destination", 20))
    default_port = 443 if scheme == "https" else 80
    if port and port != default_port:
        flags.append((f"Non-standard port {port}", 10))

    # ---- path / query signals (structural only; nothing is fetched) ----
    query_pairs = parse_qsl(parts.query, keep_blank_values=True)
    query_names = [key.lower() for key, _ in query_pairs]
    decoded_path = unquote(parts.path).lower()
    if any(key in SENSITIVE_PARAMS for key in query_names):
        flags.append(("Sensitive-looking query parameter", 20))
    redirect_params = {"url", "redirect", "redirect_url", "next", "return",
                       "returnurl", "continue", "dest", "destination", "goto"}
    for key, value in query_pairs:
        if key.lower() in redirect_params:
            target = unquote(value).strip()
            target_host = (urlsplit(target).hostname or "").lower() \
                if "://" in target or target.startswith("//") else ""
            if target_host and target_host != host:
                flags.append((
                    "Redirect parameter points to a different host "
                    f"({target_host})", 20))
                break
    if len(query_pairs) > 8:
        flags.append(("Unusually many query parameters", 10))
    if any(len(value) > 200 for _, value in query_pairs):
        flags.append(("Very long query parameter value (possible encoded payload)", 10))
    if re.search(r"%25[0-9a-f]{2}", candidate, re.I):
        flags.append(("Double percent-encoding in URL", 15))
    registrable_label = host.split(".")[-2] if host.count(".") >= 1 else host
    for brand in BRANDS:
        if brand in decoded_path and registrable_label != brand:
            flags.append((f"Brand name '{brand}' appears in the URL path, not the domain", 15))
            break
    if re.search(r"\.(exe|scr|msi|apk|bat|cmd|ps1|jar|hta|lnk)$", decoded_path):
        flags.append(("URL path ends in an executable download", 25))
    elif re.search(r"\.(zip|rar|7z|iso|img)$", decoded_path):
        flags.append(("URL path ends in an archive/disk-image download", 10))
    credential_path = bool(re.search(
        r"/(login|signin|sign-in|verify|verification|secure|account|password|otp)\b",
        decoded_path))
    if credential_path and flags:
        flags.append((
            "Credential-collection style path on a host with other risk signals", 10))
    if len(candidate) > 120:
        flags.append(("Unusually long URL", 10))
    if scheme == "http":
        flags.append(("Connection does not use HTTPS", 15))

    # Normalised form: lowercase scheme/host, IDNA-encoded host, trailing
    # dot and default port removed, credentials/fragment/sensitive query
    # values redacted. This is the form safe to store and display.
    normalised_host = encoded_host
    if ":" in normalised_host and not normalised_host.startswith("["):
        normalised_host = f"[{normalised_host}]"
    netloc = normalised_host + (f":{port}" if port and port != default_port else "")
    normalised = redact_url(urlunsplit((scheme, netloc, parts.path or "/", parts.query, "")))

    score = sum(weight for _, weight in flags)
    return _result(
        "url",
        redact_url(candidate),
        score,
        [finding for finding, _ in flags],
        "URL inspection is heuristic only; no network request was made and the "
        "site was not visited. Sensitive query values are redacted before storage.",
        {
            "host": host,
            "decoded_host": decoded_host,
            "registrable_domain_approx": (
                None if effective_ip is not None else _registrable_domain(encoded_host)),
            "is_ip": effective_ip is not None,
            "ip_version": effective_ip.version if effective_ip is not None else None,
            "scheme": scheme,
            "port": port,
            "path": parts.path[:200],
            "query_param_names": sorted(set(query_names))[:20],
            "normalized_url": normalised,
            # Threat intel is never queried automatically on scan: sending
            # the indicator to a provider needs the user's explicit lookup.
            "threat_intel": {
                "checked": False,
                "note": "Not checked automatically; use the explicit "
                        "threat-intel lookup to send this indicator to "
                        "configured providers.",
            },
        },
        flags=flags,
    )


# ------------------------------------------------------------------------- Email

_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)

_EMAIL_RULES: list[tuple[str, str, int]] = [
    ("Urgent or threatening language",
     r"\b(urgent|immediately|within 24 hours|suspended|blocked|act now|account will be closed)\b", 18),
    ("Credential or password request",
     r"\b(password|verify your account|credentials|one.time.password|otp|share your pin)\b", 25),
    ("Financial or prize lure",
     r"\b(prize|winner|claim your|refund|bank transfer|gift card|you have won)\b", 18),
    ("Link-shortener or redirect wording",
     r"\b(bit\.ly|tinyurl|shorturl|click here)\b", 12),
    ("Attachment pressure",
     r"\b(open the attachment|enable macros|invoice attached|enable content)\b", 20),
    # Roman Urdu lures aimed at the local audience.
    ("Roman Urdu urgency / account-threat lure",
     r"\b(account band|band ho jaye ga|band ho jayega|foran verify|foran tasdeeq|"
     r"account block ho|sim band|number band ho)\b", 22),
    ("Roman Urdu prize / money lure",
     r"\b(inaam jeeta|inaam jeet|paisa bhejo|paise bhejo|raqam bhejo|lottery lagi|"
     r"muft balance|free balance mila)\b", 20),
    ("Generic greeting with account threat",
     r"\b(dear (customer|user|member|account holder)|valued customer)\b[^.]{0,80}"
     r"\b(account|verify|suspend|blocked|closed)\b", 12),
    ("Secrecy pressure (do not tell / do not call)",
     r"\b(do not (tell|inform|call|contact)|keep (this|it) secret|"
     r"don't tell anyone|kisi ko (mat|na) batao)\b", 18),
    ("Unusual payment method request",
     r"\b(gift cards?|bitcoin|cryptocurrency|wire transfer|western union|"
     r"pay (with|via|using) (gift|bitcoin|crypto))\b", 20),
    ("Deadline / countdown pressure",
     r"\b(within \d+ (hours?|minutes?)|expires? (today|in \d+)|last chance|"
     r"final (notice|warning))\b", 12),
    ("Roman Urdu credential request",
     r"\b(otp batao|otp bhejo|pin batao|pin bhejo|password batao|code batao|"
     r"tasdeeqi code)\b", 28),
]


def email_analysis(content: str, headers: str = ""):
    flags: list[tuple[str, int]] = [
        (name, weight) for name, pattern, weight in _EMAIL_RULES if re.search(pattern, content, re.I)
    ]

    urls = _URL_RE.findall(content)[:10]
    # Defanged indicators (hxxp://, evil[.]example) are how phishing is
    # often forwarded/shared; normalise them so they are still inspected.
    defanged = re.findall(r"hxxps?://(?:\[\.\]|\(\.\)|[^\s<>\"')\]])+", content, re.I)
    defanged += [
        "https://" + match.replace("[.]", ".").replace("(.)", ".")
        for match in re.findall(
            r"\b[\w-]+(?:\[\.\]|\(\.\))[\w.-]+(?:/[^\s<>\"')\]]*)?", content)
    ]
    if defanged:
        flags.append(("Defanged link(s) in email body (hxxp / [.] style)", 10))
        for item in defanged:
            normalised_item = re.sub(r"^hxxp", "http", item, flags=re.I)
            normalised_item = normalised_item.replace("[.]", ".").replace("(.)", ".")
            if normalised_item not in urls:
                urls.append(normalised_item)
    # www. links, excluding anchor *text* (already judged by the mismatch
    # check above; treating shown text as a real link double-counts it).
    without_anchors = re.sub(r"<a\s[^>]*>.*?</a>", " ", content, flags=re.I | re.S)
    for www in re.findall(r"\bwww\.[^\s<>\"')\]]+", without_anchors, re.I):
        if not any(www in url for url in urls):
            urls.append("https://" + www)
    urls = urls[:10]
    # HTML anchor text that shows one domain but links to another.
    for href, text in re.findall(
            r'<a\s[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', content, re.I | re.S):
        text_domain = re.search(r"\b([\w-]+(?:\.[\w-]+)+)\b", re.sub(r"<[^>]+>", " ", text))
        try:
            href_host = (urlsplit(href).hostname or "").lower()
        except ValueError:
            href_host = ""
        if text_domain and href_host:
            shown = text_domain.group(1).lower().removeprefix("www.")
            if shown != href_host and not href_host.endswith("." + shown):
                flags.append((
                    f"Link text shows {shown} but actually points to {href_host}", 30))
    worst_url_score = 0
    for url in urls:
        try:
            worst_url_score = max(worst_url_score, url_analysis(url.rstrip(".,;"))["score"])
        except ValueError:
            flags.append(("Malformed link in email body", 10))
    if worst_url_score >= 60:
        flags.append(("Email contains a high-risk link", 35))
    elif worst_url_score >= 25:
        flags.append(("Email contains a suspicious link", 15))

    # Attachment references in the body (filenames mentioned / pressure to
    # open). Executable or double-extension names are the dangerous ones.
    attachment_refs = sorted({
        match.group(0)
        for match in re.finditer(
            r"\b[\w][\w.-]{0,80}\.(?:exe|scr|bat|cmd|ps1|vbs|js|jar|msi|hta|lnk|"
            r"docm|xlsm|pptm|zip|rar|7z|iso|img|html?|svg|pdf|docx?|xlsx?)\b",
            content, re.I,
        )
    })[:10]
    for ref in attachment_refs:
        lowered = ref.lower()
        parts = lowered.rsplit(".", 2)
        if len(parts) == 3 and parts[1] in _DOCUMENT_EXTS and parts[2] in _EXECUTABLE_EXTS:
            flags.append((f"Attachment reference '{ref}' hides an executable behind a document extension", 30))
        elif lowered.rsplit(".", 1)[-1] in _EXECUTABLE_EXTS:
            flags.append((f"Executable attachment referenced: {ref}", 25))
        elif lowered.rsplit(".", 1)[-1] in {"docm", "xlsm", "pptm"}:
            flags.append((f"Macro-enabled Office attachment referenced: {ref}", 25))
        elif lowered.rsplit(".", 1)[-1] in {"html", "htm", "svg"}:
            flags.append((
                f"HTML/SVG attachment referenced: {ref} "
                "(can carry a fake login form)", 25))
        elif lowered.rsplit(".", 1)[-1] in {"iso", "img"}:
            flags.append((
                f"Disk-image attachment referenced: {ref} "
                "(often used to bypass attachment filters)", 20))

    def _host_of(url: str) -> str:
        try:
            return (urlsplit(url.rstrip(".,;")).hostname or "").lower()
        except ValueError:
            return ""

    link_domains = sorted({host for host in map(_host_of, urls) if host})
    sender_domain = ""
    headers_provided = bool(headers and headers.strip())
    if headers_provided:
        # Parse only. Authentication-Results is trusted as reported by the
        # receiving server; DKIM signatures are NOT cryptographically verified.
        message = Parser().parsestr(headers)
        auth_results = (message.get("Authentication-Results") or "").lower()
        auth_summary: dict[str, str] = {}
        if not auth_results:
            flags.append((
                "No Authentication-Results header provided "
                "(SPF/DKIM/DMARC could not be checked)", 10))
        for mechanism in ("spf", "dkim", "dmarc"):
            match = re.search(rf"\b{mechanism}=([a-z]+)", auth_results)
            auth_summary[mechanism] = match.group(1) if match else "not_reported"
            if auth_summary[mechanism] in {"fail", "softfail"}:
                flags.append((f"{mechanism.upper()} check failed (per Authentication-Results)", 25))
            elif auth_summary[mechanism] == "none" and mechanism == "dmarc":
                flags.append(("DMARC policy is 'none' (no enforcement) per Authentication-Results", 10))
        display_name, from_address = parseaddr(message.get("From") or "")
        _, reply_to = parseaddr(message.get("Reply-To") or "")
        _, return_path = parseaddr(message.get("Return-Path") or "")
        from_domain = from_address.rsplit("@", 1)[-1].lower() if "@" in from_address else ""
        sender_domain = from_domain
        if not from_address or "@" not in from_address:
            flags.append(("From header missing or not a valid address", 20))
        if from_domain:
            decoded_sender = _decode_host(from_domain)
            if "xn--" in from_domain or any(ord(c) > 127 for c in decoded_sender):
                flags.append((
                    f"Sender domain is punycode/internationalised: {decoded_sender}", 20))
            sender_label = decoded_sender.split(".")[-2] if "." in decoded_sender else decoded_sender
            for brand in BRANDS:
                if sender_label != brand and _skeleton(sender_label) == brand:
                    flags.append((
                        f"Sender domain imitates '{brand}' with lookalike characters", 35))
                    break
            freemail = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
                        "live.com", "icloud.com", "proton.me", "protonmail.com"}
            if from_domain in freemail and display_name:
                display_normalized = re.sub(r"[^a-z]", "", display_name.lower())
                if any(word in display_normalized for word in
                       ("bank", "support", "security", "official", "admin", "billing")):
                    flags.append((
                        "Official-sounding display name sent from a free-mail domain", 20))
        reply_domain = reply_to.rsplit("@", 1)[-1].lower() if "@" in reply_to else ""
        return_domain = return_path.rsplit("@", 1)[-1].lower() if "@" in return_path else ""
        if reply_domain and from_domain and reply_domain != from_domain:
            flags.append(("Reply-To domain differs from sender domain", 20))
        if return_domain and from_domain and return_domain != from_domain:
            flags.append(("Return-Path domain differs from sender domain", 15))
        message_id = (message.get("Message-ID") or "").strip().strip("<>")
        if "@" in message_id and from_domain:
            mid_domain = message_id.rsplit("@", 1)[-1].lower()
            if mid_domain and mid_domain != from_domain and not mid_domain.endswith("." + from_domain):
                flags.append(("Message-ID domain differs from sender domain", 10))
        # Sender/link mismatch: links that leave the sender's domain entirely
        # (subdomains of the sender domain are fine).
        if from_domain and link_domains:
            external = [
                d for d in link_domains
                if d != from_domain and not d.endswith("." + from_domain)
            ]
            if external:
                flags.append((
                    f"Link domain(s) {', '.join(external[:3])} do not match sender domain {from_domain}",
                    15,
                ))
        # Attachment parts declared in pasted headers.
        for header_name in ("Content-Disposition", "Content-Type"):
            for value in message.get_all(header_name) or []:
                name_match = re.search(r'filename\*?="?([^";]+)"?', value, re.I) or re.search(
                    r'name="?([^";]+)"?', value, re.I)
                if name_match and "attachment" in value.lower() or (
                    name_match and header_name == "Content-Disposition"
                ):
                    ref = name_match.group(1).strip()
                    if ref and ref not in attachment_refs:
                        attachment_refs.append(ref)
                    if ref.lower().rsplit(".", 1)[-1] in _EXECUTABLE_EXTS:
                        flags.append((f"Executable attachment declared in headers: {ref}", 30))
        if display_name and "@" in display_name and display_name.strip().lower() != from_address.lower():
            flags.append(("Display name looks like a different email address", 20))
        elif display_name and from_domain:
            display_normalized = re.sub(r"[^a-z]", "", display_name.lower())
            for brand in BRANDS:
                if brand in display_normalized and brand not in from_domain.replace("-", ""):
                    flags.append((f"Display name invokes '{brand}' but sender domain does not match", 25))
                    break

    if not headers_provided:
        auth_summary = {"spf": "not_provided", "dkim": "not_provided",
                        "dmarc": "not_provided"}
    score = sum(weight for _, weight in flags)
    summary = (
        "Text/header heuristic analysis only. Sender identity was not cryptographically "
        "verified and no link was opened."
        if headers_provided
        else "Text-only analysis. Sender identity, headers, and actual links were not verified; "
             "embedded links were inspected structurally without being opened."
    )
    return _result(
        "email",
        "Email text analysis",
        score,
        [finding for finding, _ in flags],
        summary,
        {
            "urls_found": len(urls),
            "worst_url_score": worst_url_score,
            "headers_provided": headers_provided,
            "sender_domain": sender_domain or None,
            "link_domains": link_domains,
            "attachment_refs": attachment_refs[:10],
            "auth_results": auth_summary,
            # Redacted (credentials/fragment/sensitive query values removed)
            # so history/reports never persist a live token from a link.
            "links": [redact_url(url.rstrip(".,;")) for url in urls[:10]],
            "threat_intel": {
                "checked": False,
                "note": "Links were inspected structurally only and were "
                        "not sent to any provider; use the explicit "
                        "threat-intel lookup for a provider verdict.",
            },
        },
        flags=flags,
    )


# ----------------------------------------------------------------------- Network

def network_analysis(scope: str):
    try:
        net = ipaddress.ip_network(scope.strip(), strict=False)
    except ValueError:
        raise ValueError("Enter a valid IP address or CIDR range") from None
    if net.is_multicast or net.is_unspecified:
        raise ValueError("Multicast and unspecified ranges are not accepted")
    if net.num_addresses > 65536:
        raise ValueError("Scope is too large; maximum supported range is 65,536 addresses")

    flags: list[tuple[str, int]] = []
    if net.is_reserved:
        flags.append(("Reserved address range — not a normal assessment target", 20))
    if not (net.is_private or net.is_loopback or net.is_link_local):
        flags.append(("Public address range — confirm written authorization before any assessment", 25))
    if net.num_addresses > 256:
        flags.append(("Large scope — verify ownership and minimize assessment scope", 15))

    score = min(60, sum(weight for _, weight in flags) + 5) if flags else 5
    return {
        "type": "network",
        "subject": str(net),
        "score": score,
        "risk": "MEDIUM" if flags else "LOW",
        "findings": [finding for finding, _ in flags]
        or ["Scope syntax valid", "No hosts or ports were contacted"],
        "finding_details": [
            {"finding": finding, "weight": weight, "category": "network"}
            for finding, weight in flags
        ],
        "summary": "Passive scope validation only. No packets were sent and no devices were probed.",
        "metadata": {
            "version": net.version,
            "addresses": net.num_addresses,
            "is_private": net.is_private,
            "is_reserved": net.is_reserved,
        },
    }


# -------------------------------------------------------------------------- File

_MAGIC: list[tuple[bytes, str]] = [
    (b"MZ", "Windows PE executable"),
    (b"\x7fELF", "ELF executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O executable"),
    (b"\xce\xfa\xed\xfe", "Mach-O executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O executable"),
    (b"\xfe\xed\xfa\xcf", "Mach-O executable"),
    (b"PK\x03\x04", "ZIP container"),
    (b"%PDF", "PDF document"),
    (b"\x89PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF8", "GIF image"),
    (b"Rar!", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"),
    (b"\xd0\xcf\x11\xe0", "OLE compound document (legacy Office)"),
    (b"\x1f\x8b", "gzip archive"),
    (b"BM", "BMP image"),
    (b"{\\rtf", "RTF document"),
    (b"L\x00\x00\x00\x01\x14\x02", "Windows shortcut (LNK)"),
]
_EXECUTABLE_EXTS = {
    "exe", "dll", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "wsh",
    "jar", "msi", "sh", "com", "hta", "lnk", "cpl", "reg", "apk",
    "php", "jsp", "asp", "aspx", "py", "rb", "pl", "psm1", "vbe", "jse",
}
_DOCUMENT_EXTS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "odt",
    "png", "jpg", "jpeg", "gif", "zip", "csv",
}
# Extensions whose content is expected to be a ZIP container (OOXML / jar / apk).
_ZIP_EXPECTED_EXTS = {"zip", "docx", "xlsx", "pptx", "jar", "apk", "odt", "ods", "odp", "epub"}
_ARCHIVE_MEMBER_EXECUTABLE = (".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".hta", ".lnk")


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in Counter(data).values())


def _expected_type(ext: str) -> str | None:
    if ext in _ZIP_EXPECTED_EXTS:
        return "ZIP container"
    return {
        "pdf": "PDF document",
        "png": "PNG image",
        "jpg": "JPEG image",
        "jpeg": "JPEG image",
        "gif": "GIF image",
        "rar": "RAR archive",
        "7z": "7z archive",
        "gz": "gzip archive",
        "doc": "OLE compound document (legacy Office)",
        "xls": "OLE compound document (legacy Office)",
        "ppt": "OLE compound document (legacy Office)",
        "bmp": "BMP image",
        "rtf": "RTF document",
        "lnk": "Windows shortcut (LNK)",
        "webp": "WebP image",
        "mp4": "MP4 video",
        "mov": "MP4 video",
    }.get(ext)


def file_analysis(data: bytes, filename: str):
    digest = hashlib.sha256(data).hexdigest()
    name = filename.replace("\\", "/").split("/")[-1]
    parts = name.lower().split(".")
    ext = parts[-1] if len(parts) > 1 else ""
    flags: list[tuple[str, int]] = []

    detected = next((label for magic, label in _MAGIC if data.startswith(magic)), "unknown")
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        detected = "WebP image"
    elif len(data) >= 12 and data[4:8] == b"ftyp":
        detected = "MP4 video"
    elif len(data) > 32773 and data[32769:32774] == b"CD001":
        detected = "ISO 9660 disk image"

    if not data:
        flags.append(("Empty file", 10))
    if any(char in filename for char in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"):
        flags.append((
            "Filename contains bidirectional-override characters "
            "(extension spoofing, e.g. invoice\u202efdp.exe)", 35))
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in filename):
        flags.append(("Filename contains control characters", 15))
    if name != name.strip() or name.endswith("."):
        flags.append(("Filename has trailing spaces/dots (Windows extension hiding)", 15))
    if not ext and data:
        flags.append(("File has no extension; type judged from content only", 5))

    if ext in _EXECUTABLE_EXTS:
        flags.append((f"Potentially executable file type: .{ext}", 35))
    if len(parts) > 2 and parts[-2] in _DOCUMENT_EXTS and ext in _EXECUTABLE_EXTS:
        flags.append(("Double extension disguising an executable", 30))
    elif len(parts) > 2 and parts[-2] in _EXECUTABLE_EXTS and ext in _DOCUMENT_EXTS:
        flags.append(("Double extension (executable name hidden before document extension)", 20))

    if "executable" in detected:
        flags.append((f"{detected} signature detected", 35))
        if ext in _DOCUMENT_EXTS:
            flags.append(("Extension does not match content (disguised executable)", 30))
    else:
        expected = _expected_type(ext)
        if expected and detected != "unknown" and detected != expected:
            flags.append((f"Extension .{ext} does not match detected content ({detected})", 25))

    if data.startswith(b"#!"):
        flags.append(("Script with shebang line", 25))
        if ext in _DOCUMENT_EXTS:
            flags.append(("Script content disguised with a document extension", 25))

    if detected == "PDF document" and (
        b"/JavaScript" in data or b"/OpenAction" in data or b"/AA" in data or b"/Launch" in data
    ):
        flags.append(("PDF contains JavaScript / auto-open action", 30))

    lowered_head = data[:65536].lower()
    if b"<html" in lowered_head or b"<!doctype html" in lowered_head or b"<svg" in lowered_head:
        if detected == "unknown":
            detected = "HTML/SVG document"
        if b"<script" in lowered_head or b"<form" in lowered_head or b'type="password"' in lowered_head or b"type='password'" in lowered_head:
            flags.append((
                "HTML/SVG contains script or a credential form "
                "(possible offline phishing page)", 35))
        elif ext in {"html", "htm", "svg"}:
            flags.append(("HTML/SVG attachment (can carry a fake login form)", 20))
    if detected == "PDF document":
        if b"/EmbeddedFile" in data:
            flags.append(("PDF contains an embedded file attachment", 20))
        if b"/Encrypt" in data:
            flags.append(("PDF is encrypted (content could not be fully inspected)", 10))

    archive_entries = None
    archive_inspected = None
    if detected == "ZIP container":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                # Listing only — members are never extracted to disk or
                # executed. The one exception is reading a small OOXML
                # .rels part in memory (size-capped) to spot external
                # relationships, a known macro/template-injection vector.
                all_infos = archive.infolist()
                archive_entries = len(all_infos)
                infos = all_infos[:500]
                archive_inspected = len(infos)
                names = [info.filename.lower() for info in infos]
                total_uncompressed = sum(info.file_size for info in infos)
                if archive_entries > 1000:
                    flags.append((f"Archive contains very many entries ({archive_entries})", 15))
                if any(member.endswith(_ARCHIVE_MEMBER_EXECUTABLE) for member in names):
                    flags.append(("Archive contains executable/script files", 35))
                if any("vbaproject.bin" in member for member in names):
                    flags.append(("Office document contains VBA macros", 35))
                if any(member.startswith(("/", "\\")) or "../" in member or "..\\" in member
                       for member in names):
                    flags.append((
                        "Archive member names contain path traversal (../) — "
                        "unsafe to extract with naive tools", 30))
                if any(info.flag_bits & 0x1 for info in infos):
                    flags.append((
                        "Archive contains password-encrypted entries "
                        "(contents could not be inspected)", 15))
                if any(member.endswith((".zip", ".rar", ".7z", ".iso", ".img"))
                       for member in names):
                    flags.append(("Archive contains a nested archive/disk image", 10))
                for info in infos:
                    if info.filename.lower().endswith(".rels") and info.file_size <= 262144:
                        try:
                            rels = archive.read(info).lower()
                        except Exception:
                            continue
                        if b"targetmode=\"external\"" in rels or b"targetmode='external'" in rels:
                            flags.append((
                                "Office document references an external template/resource "
                                "(template-injection vector)", 30))
                            break
                if total_uncompressed > 50 * 1024 * 1024 or (
                    data and total_uncompressed / max(len(data), 1) > 100
                ):
                    flags.append(("Suspicious compression ratio (possible zip bomb)", 25))
        except zipfile.BadZipFile:
            flags.append(("ZIP signature but archive is unreadable/corrupt", 10))

    entropy = round(_entropy(data), 2)
    if entropy > 7.5 and detected == "unknown":
        flags.append(("Very high entropy with unknown type (packed/encrypted?)", 15))

    metadata = {
        "size_bytes": len(data),
        "sha256": digest,
        "extension": ext or "none",
        "detected_type": detected,
        # Guessed from the extension only; detected_type (magic bytes) wins.
        "mime_guess_from_extension": mimetypes.guess_type(name)[0],
        "entropy": entropy,
        "storage": "memory-only; file was not stored, executed, or sent anywhere",
        # Hash reputation is opt-in only: by default not even the hash
        # leaves this server. See POST /api/scans/file?check_reputation=true
        # (explicit user consent; only the SHA-256 is sent, never the file).
        "hash_reputation": {
            "checked": False,
            "opt_in_required": True,
            "note": "Hash reputation was not checked. Opt in explicitly to "
                    "send only the SHA-256 hash to configured providers; "
                    "the file itself is never uploaded.",
        },
    }
    if archive_entries is not None:
        metadata["archive_entries"] = archive_entries
        metadata["archive_entries_inspected"] = archive_inspected

    score = sum(weight for _, weight in flags)
    return _result(
        "file",
        name[:200],
        score,
        [finding for finding, _ in flags] or ["No simple executable indicator detected"],
        "SHA-256 computed locally in memory. File was not executed, stored, "
        "or uploaded to a third party. This is not an antivirus verdict.",
        metadata,
        flags=flags,
    )
