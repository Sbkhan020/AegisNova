"""Master-prompt modules: IP/full scan, news RSS, alerts, NOVA history,
threat indicators, devices/assets/vuln, phishing simulator, exports.
No fake data: news from real RSS, indicators from own scans/manual entry,
external reputation only when provider keys configured (else labelled blocked).
"""
import csv, io, ipaddress, json, re, urllib.request, xml.etree.ElementTree as ET
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from . import analyzers
from .assistant import assistant_reply
from .db import get_db
from .models import (Bookmark, ChatMessage, ChatSession, Device, NetworkAsset,
                     NewsArticle, Scan, SecurityAlert, ThreatIndicator, User, VulnFinding)

FEEDS = [
    ("CISA", "Vulnerabilities", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("The Hacker News", "Latest", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "Malware", "https://www.bleepingcomputer.com/feed/"),
    ("Krebs on Security", "Data Breaches", "https://krebsonsecurity.com/feed/"),
]
SCENARIOS = [
    {"id": 1, "title": "TRAINING EXAMPLE — bank SMS", "body": "Your account will be closed today. Verify OTP at bit.ly/example-bank", "question": "Safest action?", "options": ["Tap link and enter OTP", "Open official bank app yourself", "Reply with OTP"], "answer": 1, "why": "Urgency + short link + OTP request = phishing. Use official app."},
    {"id": 2, "title": "TRAINING EXAMPLE — invoice", "body": "Attachment: Invoice.pdf.exe from unknown sender", "question": "What is this file?", "options": ["PDF document", "Executable program", "Image"], "answer": 1, "why": "Final extension .exe = program."},
    {"id": 3, "title": "TRAINING EXAMPLE — IT password reset", "body": "IT team: share your password to keep email active", "question": "Correct response?", "options": ["Share password", "Refuse and report via official channel", "Share half"], "answer": 1, "why": "Real IT never asks passwords."},
]

class IPIn(BaseModel): ip: str = Field(max_length=60)
class FullIn(BaseModel):
    url: str | None = Field(default=None, max_length=2000)
    email_text: str | None = Field(default=None, max_length=20000)
class AlertPatch(BaseModel): status: str
class NovaIn(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    session_id: int | None = None
class DeviceIn(BaseModel): name: str = Field(max_length=120); os_info: str = Field(default="", max_length=200)
class AssetIn(BaseModel): name: str = Field(max_length=120); scope: str = Field(max_length=100); authorized: bool = False; notes: str = Field(default="", max_length=500)
class VulnIn(BaseModel): asset: str = Field(max_length=200); software: str = Field(max_length=200); version: str = Field(default="", max_length=80); cve_id: str = Field(default="", max_length=40)
class IndicatorIn(BaseModel): kind: str = Field(max_length=20); value: str = Field(max_length=500); category: str = Field(default="", max_length=60); severity: str = "MEDIUM"
class SimAnswer(BaseModel): scenario_id: int; choice: int

def _save_scan(db, user, kind, subject, result):
    s = Scan(user_id=user.id, scan_type=kind, subject=subject[:500],
             risk=result.get("risk", "LOW"), score=int(result.get("score", 0)),
             findings_json=json.dumps(result))
    db.add(s); db.commit(); db.refresh(s)
    if s.risk == "HIGH":
        db.add(SecurityAlert(user_id=user.id, scan_id=s.id, title=f"High-risk {kind}: {subject[:120]}", severity="HIGH", source="scan")); db.commit()
    return {"id": s.id, "scan_type": kind, "subject": s.subject, **result}

def make_router(current_user):
    r = APIRouter()

    @r.post("/api/scans/ip")
    def ip_scan(p: IPIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
        try: ip = ipaddress.ip_address(p.ip.strip())
        except ValueError: raise HTTPException(422, "Invalid IP address")
        findings, score = [], 0
        kind = "private" if ip.is_private else "public"
        if ip.is_private: findings.append("Private/internal address — not internet-routable"); score += 10
        if ip.is_reserved or ip.is_loopback or ip.is_link_local: findings.append("Reserved/loopback/link-local address"); score += 30
        if ip.is_multicast: findings.append("Multicast address"); score += 20
        if not findings: findings.append("Public address; reputation requires configured threat-intel provider (blocked without API key)")
        result = {"risk": "HIGH" if score >= 50 else "MEDIUM" if score >= 20 else "LOW", "score": score,
                  "findings": findings, "version": ip.version, "classification": kind,
                  "reputation": "configuration_required", "recommendations": ["Verify ownership/authorization before any testing", "Configure AbuseIPDB/VirusTotal key for reputation"]}
        return _save_scan(db, user, "ip", str(ip), result)

    @r.post("/api/scans/full")
    def full_scan(p: FullIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
        if not p.url and not p.email_text: raise HTTPException(422, "Provide url and/or email_text")
        parts, failures = {}, {}
        if p.url:
            try: parts["url"] = _save_scan(db, user, "url", p.url, analyzers.url_analysis(p.url))
            except Exception as e: failures["url"] = str(e)
        if p.email_text:
            try: parts["email"] = _save_scan(db, user, "email", p.email_text[:120], analyzers.email_analysis(p.email_text))
            except Exception as e: failures["email"] = str(e)
        worst = max([v.get("score", 0) for v in parts.values()], default=0)
        return {"parts": parts, "failures": failures, "combined_score": worst,
                "combined_risk": "HIGH" if worst >= 50 else "MEDIUM" if worst >= 20 else "LOW"}

    @r.get("/api/dashboard/overview")
    def overview(user: User = Depends(current_user), db: Session = Depends(get_db)):
        scans = db.query(Scan).filter(Scan.user_id == user.id).all()
        total = len(scans); high = sum(s.risk == "HIGH" for s in scans); med = sum(s.risk == "MEDIUM" for s in scans)
        # Documented score: 100 - weighted share of risky results; not device security.
        score = 100 if total == 0 else max(0, round(100 - (high * 60 + med * 25) / total))
        return {"security_score": score, "score_method": "100 - (HIGH*60 + MEDIUM*25)/total scans; measures scan outcomes only, not device security",
                "total_scans": total, "threats_detected": high + med, "high_risk": high, "medium_risk": med,
                "websites_scanned": sum(s.scan_type == "url" for s in scans), "files_scanned": sum(s.scan_type == "file" for s in scans),
                "open_alerts": db.query(SecurityAlert).filter(SecurityAlert.user_id == user.id, SecurityAlert.status == "new").count()}

    @r.post("/api/news/refresh")
    def news_refresh(user: User = Depends(current_user), db: Session = Depends(get_db)):
        added, errors = 0, {}
        for pub, cat, url in FEEDS:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "AegisNova/1.3"})
                data = urllib.request.urlopen(req, timeout=10).read(2_000_000)
                root = ET.fromstring(data)
                for item in root.iter("item"):
                    def t(tag):
                        e = item.find(tag); return (e.text or "").strip() if e is not None else ""
                    link, title = t("link"), t("title")
                    if not link.startswith("http") or not title: continue
                    if db.query(NewsArticle).filter(NewsArticle.url == link).first(): continue
                    summary = re.sub("<[^>]+>", "", t("description"))[:600]
                    db.add(NewsArticle(title=title[:500], url=link[:1000], publisher=pub, category=cat, summary=summary, published_at=t("pubDate")[:80])); added += 1
                db.commit()
            except Exception as e: errors[pub] = type(e).__name__; db.rollback()
        return {"added": added, "errors": errors, "total": db.query(NewsArticle).count(), "fetched_at": datetime.now(timezone.utc).isoformat()}

    @r.get("/api/news")
    def news(category: str | None = None, q: str | None = None, user: User = Depends(current_user), db: Session = Depends(get_db)):
        query = db.query(NewsArticle)
        if category: query = query.filter(NewsArticle.category == category)
        if q: query = query.filter(NewsArticle.title.ilike(f"%{q}%"))
        rows = query.order_by(NewsArticle.id.desc()).limit(100).all()
        saved = {b.article_id for b in db.query(Bookmark).filter(Bookmark.user_id == user.id)}
        return {"articles": [{"id": a.id, "title": a.title, "url": a.url, "publisher": a.publisher, "category": a.category, "summary": a.summary, "published_at": a.published_at, "bookmarked": a.id in saved} for a in rows],
                "status": "ok" if rows else "empty — POST /api/news/refresh to fetch RSS"}

    @r.post("/api/news/bookmarks/{article_id}")
    def bookmark(article_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
        if not db.get(NewsArticle, article_id): raise HTTPException(404, "Article not found")
        ex = db.query(Bookmark).filter(Bookmark.user_id == user.id, Bookmark.article_id == article_id).first()
        if ex: db.delete(ex); db.commit(); return {"bookmarked": False}
        db.add(Bookmark(user_id=user.id, article_id=article_id)); db.commit(); return {"bookmarked": True}

    @r.get("/api/alerts")
    def alerts(user: User = Depends(current_user), db: Session = Depends(get_db)):
        # Sync alerts from existing high scans (actual events only)
        existing = {a.scan_id for a in db.query(SecurityAlert).filter(SecurityAlert.user_id == user.id)}
        for s in db.query(Scan).filter(Scan.user_id == user.id, Scan.risk == "HIGH"):
            if s.id not in existing:
                db.add(SecurityAlert(user_id=user.id, scan_id=s.id, title=f"High-risk {s.scan_type}: {s.subject[:120]}", severity="HIGH", source="scan"))
        db.commit()
        rows = db.query(SecurityAlert).filter(SecurityAlert.user_id == user.id).order_by(SecurityAlert.id.desc()).limit(100).all()
        return {"alerts": [{"id": a.id, "scan_id": a.scan_id, "title": a.title, "severity": a.severity, "status": a.status, "source": a.source, "created_at": a.created_at.isoformat()} for a in rows]}

    @r.patch("/api/alerts/{alert_id}")
    def alert_patch(alert_id: int, p: AlertPatch, user: User = Depends(current_user), db: Session = Depends(get_db)):
        if p.status not in ("new", "acknowledged", "resolved", "false_positive"): raise HTTPException(422, "Invalid status")
        a = db.get(SecurityAlert, alert_id)
        if not a or a.user_id != user.id: raise HTTPException(404, "Alert not found")
        a.status = p.status; db.commit(); return {"id": a.id, "status": a.status}

    @r.post("/api/nova/chat")
    def nova_chat(p: NovaIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
        sess = db.get(ChatSession, p.session_id) if p.session_id else None
        if sess and sess.user_id != user.id: raise HTTPException(404, "Conversation not found")
        if not sess:
            sess = ChatSession(user_id=user.id, title=p.message[:80]); db.add(sess); db.commit(); db.refresh(sess)
        history = [{"role": m.role, "content": m.content} for m in db.query(ChatMessage).filter(ChatMessage.session_id == sess.id).order_by(ChatMessage.id).all()[-10:]]
        reply = assistant_reply(p.message, db, user, history)
        db.add(ChatMessage(session_id=sess.id, role="user", content=p.message))
        db.add(ChatMessage(session_id=sess.id, role="assistant", content=reply.get("reply", ""), mode=reply.get("mode", "")))
        db.commit()
        return {"session_id": sess.id, **reply}

    @r.get("/api/nova/conversations")
    def nova_list(user: User = Depends(current_user), db: Session = Depends(get_db)):
        rows = db.query(ChatSession).filter(ChatSession.user_id == user.id).order_by(ChatSession.id.desc()).limit(50).all()
        return {"conversations": [{"id": s.id, "title": s.title, "created_at": s.created_at.isoformat()} for s in rows]}

    @r.get("/api/nova/conversations/{sid}")
    def nova_get(sid: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
        s = db.get(ChatSession, sid)
        if not s or s.user_id != user.id: raise HTTPException(404, "Conversation not found")
        msgs = db.query(ChatMessage).filter(ChatMessage.session_id == sid).order_by(ChatMessage.id).all()
        return {"id": s.id, "title": s.title, "messages": [{"role": m.role, "content": m.content, "mode": m.mode} for m in msgs]}

    @r.delete("/api/nova/conversations/{sid}", status_code=204)
    def nova_del(sid: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
        s = db.get(ChatSession, sid)
        if not s or s.user_id != user.id: raise HTTPException(404, "Conversation not found")
        db.query(ChatMessage).filter(ChatMessage.session_id == sid).delete(); db.delete(s); db.commit()

    @r.get("/api/threats")
    def threats(q: str | None = None, user: User = Depends(current_user), db: Session = Depends(get_db)):
        rows = db.query(ThreatIndicator).order_by(ThreatIndicator.id.desc()).limit(100).all()
        own = [{"kind": s.scan_type, "value": s.subject, "category": "own high-risk scan", "severity": s.risk, "source": "your scans"} for s in db.query(Scan).filter(Scan.user_id == user.id, Scan.risk == "HIGH").limit(50)]
        items = [{"kind": t.kind, "value": t.value, "category": t.category, "severity": t.severity, "source": t.source} for t in rows] + own
        if q: items = [i for i in items if q.lower() in i["value"].lower()]
        return {"indicators": items, "external_feeds": "configuration_required without provider API keys"}

    @r.post("/api/threats")
    def threat_add(p: IndicatorIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
        if user.role not in ("admin", "analyst", "super_admin"): raise HTTPException(403, "Analyst/admin only")
        t = ThreatIndicator(**p.model_dump(), source=f"manual:{user.role}"); db.add(t); db.commit(); return {"id": t.id}

    @r.get("/api/devices")
    def devices(user: User = Depends(current_user), db: Session = Depends(get_db)):
        return {"devices": [{"id": d.id, "name": d.name, "os_info": d.os_info, "status": d.status, "last_checkin": d.last_checkin.isoformat(), "note": "inventory only — no endpoint agent, no real-time protection claim"} for d in db.query(Device).filter(Device.user_id == user.id)]}

    @r.post("/api/devices")
    def device_add(p: DeviceIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
        d = Device(user_id=user.id, **p.model_dump()); db.add(d); db.commit(); return {"id": d.id}

    @r.post("/api/devices/{did}/checkin")
    def device_checkin(did: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
        d = db.get(Device, did)
        if not d or d.user_id != user.id: raise HTTPException(404, "Device not found")
        d.last_checkin = datetime.now(timezone.utc); d.status = "checked_in"; db.commit(); return {"id": d.id, "status": d.status}

    @r.get("/api/assets")
    def assets(user: User = Depends(current_user), db: Session = Depends(get_db)):
        return {"assets": [{"id": a.id, "name": a.name, "scope": a.scope, "authorized": a.authorized, "notes": a.notes} for a in db.query(NetworkAsset).filter(NetworkAsset.user_id == user.id)]}

    @r.post("/api/assets")
    def asset_add(p: AssetIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
        try: ipaddress.ip_network(p.scope, strict=False)
        except ValueError: raise HTTPException(422, "Invalid IP/CIDR scope")
        a = NetworkAsset(user_id=user.id, **p.model_dump()); db.add(a); db.commit(); return {"id": a.id, "monitoring": "inventory only — no scanning/probing performed"}

    @r.get("/api/vulnerabilities")
    def vulns(user: User = Depends(current_user), db: Session = Depends(get_db)):
        return {"findings": [{"id": v.id, "asset": v.asset, "software": v.software, "version": v.version, "cve_id": v.cve_id, "severity": v.severity, "evidence": v.evidence, "remediation": v.remediation} for v in db.query(VulnFinding).filter(VulnFinding.user_id == user.id)]}

    @r.post("/api/vulnerabilities")
    def vuln_add(p: VulnIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
        if p.cve_id and not re.fullmatch(r"CVE-\d{4}-\d{4,}", p.cve_id, re.I): raise HTTPException(422, "Invalid CVE id")
        v = VulnFinding(user_id=user.id, **p.model_dump(), severity="potential",
                        evidence="Version recorded by owner; potential until verified against NVD/vendor advisory",
                        remediation="Check vendor advisory, patch to fixed version, re-verify")
        db.add(v); db.commit(); return {"id": v.id, "severity": v.severity, "nvd_lookup": "https://nvd.nist.gov/vuln/detail/" + p.cve_id if p.cve_id else None}

    @r.get("/api/simulator")
    def simulator(user: User = Depends(current_user)):
        return {"label": "TRAINING SIMULATION — safe examples, no real phishing, no credential collection",
                "scenarios": [{k: v for k, v in s.items() if k != "answer"} for s in SCENARIOS]}

    @r.post("/api/simulator/answer")
    def sim_answer(p: SimAnswer, user: User = Depends(current_user)):
        s = next((x for x in SCENARIOS if x["id"] == p.scenario_id), None)
        if not s: raise HTTPException(404, "Scenario not found")
        return {"correct": p.choice == s["answer"], "why": s["why"]}

    @r.get("/api/reports/scans.csv", response_class=PlainTextResponse)
    def scans_csv(user: User = Depends(current_user), db: Session = Depends(get_db)):
        out = io.StringIO(); w = csv.writer(out); w.writerow(["id", "type", "subject", "risk", "score", "created_at"])
        for s in db.query(Scan).filter(Scan.user_id == user.id).order_by(Scan.id.desc()):
            w.writerow([s.id, s.scan_type, s.subject, s.risk, s.score, s.created_at.isoformat()])
        return PlainTextResponse(out.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=aegisnova-scans.csv"})

    @r.get("/api/account/export")
    def account_export(user: User = Depends(current_user), db: Session = Depends(get_db)):
        return {"user": {"id": user.id, "name": user.name, "email": user.email, "role": user.role},
                "scans": db.query(Scan).filter(Scan.user_id == user.id).count(),
                "alerts": db.query(SecurityAlert).filter(SecurityAlert.user_id == user.id).count(),
                "devices": db.query(Device).filter(Device.user_id == user.id).count(),
                "note": "Counts + profile only; use scans.csv / report.json for scan data. No secrets exported."}
    return r
