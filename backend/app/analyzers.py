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
import re
import zipfile
from collections import Counter
from email.parser import Parser
from email.utils import parseaddr
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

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


def _result(kind, subject, score, findings, summary, metadata=None):
    score = max(0, min(100, int(score)))
    return {
        "type": kind,
        "subject": subject[:500],
        "score": score,
        "risk": risk_level(score),
        "findings": findings or ["No configured heuristic matched"],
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


def redact_url(candidate: str) -> str:
    """Strip credentials, fragment and sensitive query values before the URL is
    returned or persisted (a submitted ?token=... must not live in the DB)."""
    parts = urlsplit(candidate)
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
    if "://" not in candidate:
        candidate = "https://" + candidate
    if any(c.isspace() for c in candidate):
        raise ValueError("Enter a valid HTTP or HTTPS URL")
    parts = urlsplit(candidate)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("Enter a valid HTTP or HTTPS URL") from None
    host = parts.hostname.lower().rstrip(".")

    flags: list[tuple[str, int]] = []

    if parts.username or parts.password:
        # Real userinfo (https://bank.example@evil.test/) — an "@" in the path
        # or query is harmless and is no longer flagged.
        flags.append(("URL embeds credentials (userinfo) — classic phishing trick", 35))

    ip = None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if re.fullmatch(r"\d+", host) or re.fullmatch(r"0x[0-9a-f]+", host):
            flags.append(("Numeric/encoded IP address used as hostname", 30))
    if ip is not None:
        flags.append(("IP address used as hostname", 25))
        if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_link_local:
            flags.append(("Hostname is a private/reserved IP address", 30))
    else:
        labels = [label for label in host.split(".") if label]
        if "xn--" in host:
            flags.append(("Punycode hostname (possible homograph impersonation)", 25))
        if len(labels) >= 5:
            flags.append(("Unusually many subdomains", 15))
        if labels and labels[-1] in SUSPICIOUS_TLDS:
            flags.append(("Non-standard or commonly abused TLD", 15))
        if labels:
            registrable = labels[-2] if len(labels) >= 2 else labels[0]
            normalized = registrable.translate(_DIGIT_LOOKALIKES).replace("-", "")
            for brand in BRANDS:
                if registrable == brand:
                    continue
                if normalized == brand:
                    flags.append((f"Domain imitates '{brand}' with lookalike characters", 40))
                    break
                threshold = 1 if len(brand) < 8 else 2
                if len(brand) >= 5 and _levenshtein(registrable.replace("-", ""), brand) <= threshold:
                    flags.append((f"Domain resembles '{brand}' (possible impersonation)", 40))
                    break
                if brand in labels[:-2]:
                    flags.append((f"Brand name '{brand}' used as a subdomain of another domain", 35))
                    break
            if registrable.count("-") >= 2:
                flags.append(("Many hyphens in domain name", 10))

    if host in SHORTENERS:
        flags.append(("URL shortener hides the real destination", 20))
    if port and port not in (80, 443):
        flags.append((f"Non-standard port {port}", 10))
    if any(key.lower() in SENSITIVE_PARAMS for key, _ in parse_qsl(parts.query)):
        flags.append(("Sensitive-looking query parameter", 20))
    if len(candidate) > 120:
        flags.append(("Unusually long URL", 10))
    if parts.scheme == "http":
        flags.append(("Connection does not use HTTPS", 15))

    score = sum(weight for _, weight in flags)
    return _result(
        "url",
        redact_url(candidate),
        score,
        [finding for finding, _ in flags],
        "URL inspection is heuristic only; no network request was made and the "
        "site was not visited. Sensitive query values are redacted before storage.",
        {"host": host, "scheme": parts.scheme, "port": port},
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
    ("Roman Urdu credential request",
     r"\b(otp batao|otp bhejo|pin batao|pin bhejo|password batao|code batao|"
     r"tasdeeqi code)\b", 28),
]


def email_analysis(content: str, headers: str = ""):
    flags: list[tuple[str, int]] = [
        (name, weight) for name, pattern, weight in _EMAIL_RULES if re.search(pattern, content, re.I)
    ]

    urls = _URL_RE.findall(content)[:10]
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
            r"\b[\w][\w .-]{0,60}?\.(?:exe|scr|bat|cmd|ps1|vbs|js|jar|msi|hta|lnk|"
            r"docm|xlsm|pptm|zip|rar|7z|iso|img|pdf|docx?|xlsx?)\b",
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

    link_domains = sorted({
        (urlsplit(url.rstrip(".,;")).hostname or "").lower()
        for url in urls if urlsplit(url.rstrip(".,;")).hostname
    })
    sender_domain = ""
    headers_provided = bool(headers and headers.strip())
    if headers_provided:
        # Parse only. Authentication-Results is trusted as reported by the
        # receiving server; DKIM signatures are NOT cryptographically verified.
        message = Parser().parsestr(headers)
        auth_results = (message.get("Authentication-Results") or "").lower()
        for mechanism in ("spf", "dkim", "dmarc"):
            if f"{mechanism}=fail" in auth_results or f"{mechanism}=softfail" in auth_results:
                flags.append((f"{mechanism.upper()} check failed (per Authentication-Results)", 25))
        display_name, from_address = parseaddr(message.get("From") or "")
        _, reply_to = parseaddr(message.get("Reply-To") or "")
        _, return_path = parseaddr(message.get("Return-Path") or "")
        from_domain = from_address.rsplit("@", 1)[-1].lower() if "@" in from_address else ""
        sender_domain = from_domain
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
        },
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
]
_EXECUTABLE_EXTS = {
    "exe", "dll", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "wsh",
    "jar", "msi", "sh", "com", "hta", "lnk", "cpl", "reg", "apk",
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
    }.get(ext)


def file_analysis(data: bytes, filename: str):
    digest = hashlib.sha256(data).hexdigest()
    name = filename.replace("\\", "/").split("/")[-1]
    parts = name.lower().split(".")
    ext = parts[-1] if len(parts) > 1 else ""
    flags: list[tuple[str, int]] = []

    detected = next((label for magic, label in _MAGIC if data.startswith(magic)), "unknown")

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

    archive_entries = None
    if detected == "ZIP container":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                # Listing only — members are never extracted or executed.
                infos = archive.infolist()[:500]
                archive_entries = len(infos)
                names = [info.filename.lower() for info in infos]
                total_uncompressed = sum(info.file_size for info in infos)
                if any(member.endswith(_ARCHIVE_MEMBER_EXECUTABLE) for member in names):
                    flags.append(("Archive contains executable/script files", 35))
                if any("vbaproject.bin" in member for member in names):
                    flags.append(("Office document contains VBA macros", 35))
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
        "entropy": entropy,
    }
    if archive_entries is not None:
        metadata["archive_entries"] = archive_entries

    score = sum(weight for _, weight in flags)
    return _result(
        "file",
        name[:200],
        score,
        [finding for finding, _ in flags] or ["No simple executable indicator detected"],
        "SHA-256 computed locally in memory. File was not executed, stored, "
        "or uploaded to a third party. This is not an antivirus verdict.",
        metadata,
    )
