"""Rule-based assistant ("Nova Assist").

Honest by design: there is no LLM connected. Replies come from deterministic
intent rules plus the asking user's own scan history, and every response is
labelled mode="rule-based". lesson_slug values match the frontend Learning
Center lesson ids (phishing, url, passwords, files); topics without a lesson
return None instead of pointing at a page that does not exist.
"""

import re

from sqlalchemy.orm import Session

from .models import Scan, User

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


def assistant_reply(message: str, db: Session, user: User) -> dict:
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
                "mode": "rule-based",
                "reply": (
                    f"Aapka last scan ({scan.scan_type}) score {scan.score}/100, risk {scan.risk} hai. "
                    "Ye heuristic indicator score hai, probability nahi. Findings report page par hain; "
                    "HIGH ho to link/file open na karein aur sender ko alag channel se verify karein."
                ),
                "lesson_slug": None,
            }
        return {
            "mode": "rule-based",
            "reply": (
                "Abhi aapka koi saved scan nahi hai. Pehle URL, email, file ya network check "
                "chalayein, phir main usi report ko samjha sakta hoon."
            ),
            "lesson_slug": None,
        }
    for pattern, slug, reply in _INTENTS:
        if re.search(pattern, text):
            return {"mode": "rule-based", "reply": reply, "lesson_slug": slug}
    return {
        "mode": "rule-based",
        "lesson_slug": None,
        "reply": (
            "Main abhi rule-based helper hoon — koi AI model connected nahi hai, aur aapka "
            "message kisi external service ko nahi bheja gaya. Phishing, URL/link safety, "
            "password/OTP, malware file, ya Wi-Fi safety par pooch sakte hain, "
            "'mera last scan' keh kar apni latest report samajh sakte hain, "
            "ya Learning Center ke lessons dekhein."
        ),
    }
