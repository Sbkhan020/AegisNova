import json
import logging
import re
import time
import uuid
from datetime import date, datetime, timedelta, timezone

from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import case, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import analyzers
from .assistant import assistant_reply
from .config import settings
from .db import SessionLocal, ensure_schema, get_db
from .models import AuditLog, Scan, User
from .schemas import AdminUserPatch, AssistantIn, EmailIn, LoginIn, NetworkIn, RegisterIn, URLIn
from .security import create_token, decode_token, hash_password, verify_password

log = logging.getLogger("aegisnova")

MAX_FAILED_LOGINS = 10
LOCKOUT_MINUTES = 15

# Rate limits are per-IP; behind a reverse proxy run uvicorn with
# --proxy-headers --forwarded-allow-ips=<proxy> so buckets are per client,
# and set REDIS_URL so limits are shared across workers.
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=settings.redis_url or "memory://",
    enabled=settings.rate_limit_enabled,
)
app = FastAPI(
    title=settings.app_name,
    version="1.1.0",
    docs_url="/docs" if settings.environment != "production" else None,
    redoc_url="/redoc" if settings.environment != "production" else None,
    openapi_url="/openapi.json" if settings.environment != "production" else None,
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "PATCH"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    expose_headers=["X-Request-ID"],
)
if settings.environment == "production":
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.hosts)

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    incoming = request.headers.get("X-Request-ID", "")
    request_id = incoming if _REQUEST_ID_RE.match(incoming) else uuid.uuid4().hex
    start = time.perf_counter()
    response = await call_next(request)
    headers = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": "no-store",
        "X-Request-ID": request_id,
    }
    # Pure JSON API: nothing may load. The dev-only docs pages need their own
    # assets, so CSP is skipped there (docs are disabled in production).
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
        headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    if settings.environment == "production":
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers.update(headers)
    # Path only, never the query string (it may contain sensitive values).
    log.info(
        "%s %s %s %.0fms rid=%s",
        request.method,
        request.url.path,
        response.status_code,
        (time.perf_counter() - start) * 1000,
        request_id,
    )
    return response


ensure_schema()

# Optional one-time admin bootstrap: promotes the configured account ONLY when
# no admin exists yet, so leaving the env var set cannot silently promote a
# later registration. Remove BOOTSTRAP_ADMIN_EMAIL after first promotion.
if settings.bootstrap_admin_email:
    with SessionLocal() as _db:
        if not _db.query(User).filter(User.role == "admin").first():
            _user = (
                _db.query(User)
                .filter(func.lower(User.email) == settings.bootstrap_admin_email.strip().lower())
                .first()
            )
            if _user:
                _user.role = "admin"
                _db.add(
                    AuditLog(
                        actor_id=None,
                        action="bootstrap.promote_admin",
                        target=f"user:{_user.id}",
                        detail="BOOTSTRAP_ADMIN_EMAIL promotion (no admin existed)",
                    )
                )
                _db.commit()
                log.warning(
                    "BOOTSTRAP: promoted %s to admin — remove BOOTSTRAP_ADMIN_EMAIL now",
                    _user.email,
                )

bearer = HTTPBearer(auto_error=False)


def current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    if not creds:
        raise HTTPException(401, "Authentication required")
    payload = decode_token(creds.credentials)
    try:
        user_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(401, "Invalid session") from None
    user = db.get(User, user_id)
    # Role is re-read from the DB (demotion is immediate); disabled accounts
    # and revoked token versions are rejected here.
    if not user or not user.is_active or payload.get("tv") != user.token_version:
        raise HTTPException(401, "Session no longer valid")
    return user


def admin_user(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(403, "Administrator access required")
    return user


def _audit(db: Session, actor_id: int | None, action: str, target: str, detail: str = "") -> None:
    db.add(AuditLog(actor_id=actor_id, action=action, target=target, detail=detail[:500]))


def _user_out(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "role": user.role,
        "is_active": bool(user.is_active),
    }


def _auth_out(user: User) -> dict:
    return {"access_token": create_token(user), "token_type": "bearer", "user": _user_out(user)}


def scan_out(scan: Scan) -> dict:
    return {
        "id": scan.id,
        "type": scan.scan_type,
        "subject": scan.subject,
        "risk": scan.risk,
        "score": scan.score,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }


def save_scan(db: Session, user: User, data: dict) -> dict:
    scan = Scan(
        user_id=user.id,
        scan_type=data["type"],
        subject=data["subject"],
        risk=data["risk"],
        score=data["score"],
        findings_json=json.dumps(data),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    data["id"] = scan.id
    data["created_at"] = scan.created_at.isoformat() if scan.created_at else None
    return data


@app.get("/api/health")
def health():
    return {"status": "ok", "app": settings.app_name}


@app.post("/api/auth/register")
@limiter.limit("5/minute")
def register(request: Request, payload: RegisterIn, db: Session = Depends(get_db)):
    user = User(
        email=str(payload.email).lower().strip(),
        name=payload.name,
        password_hash=hash_password(payload.password),
        role="user",
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        # Concurrent duplicate registration (no check-then-insert race).
        db.rollback()
        raise HTTPException(409, "Email is already registered") from None
    db.refresh(user)
    return _auth_out(user)


@app.post("/api/auth/login")
@limiter.limit("8/minute")
def login(request: Request, payload: LoginIn, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == str(payload.email).lower().strip()).first()
    now = datetime.now(timezone.utc)
    if user and user.locked_until:
        locked_until = user.locked_until
        if locked_until.tzinfo is None:  # SQLite returns naive datetimes
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > now:
            raise HTTPException(429, "Too many failed attempts; try again later")
    # verify_password runs a dummy Argon2 check for unknown emails so the
    # response time does not reveal whether the account exists.
    if not verify_password(payload.password, user.password_hash if user else None):
        if user:
            user.failed_logins = (user.failed_logins or 0) + 1
            if user.failed_logins >= MAX_FAILED_LOGINS:
                user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
                user.failed_logins = 0
                _audit(db, user.id, "auth.lockout", f"user:{user.id}",
                       f"Locked for {LOCKOUT_MINUTES} minutes after repeated failures")
            db.commit()
        raise HTTPException(401, "Incorrect email or password")
    if not user.is_active:
        raise HTTPException(401, "Incorrect email or password")
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    db.commit()
    return _auth_out(user)


@app.post("/api/auth/logout")
def logout(user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Revoke every token issued so far for this account (all sessions)."""
    user.token_version = (user.token_version or 0) + 1
    _audit(db, user.id, "auth.logout", f"user:{user.id}", "Token version bumped")
    db.commit()
    return {"status": "ok"}


@app.get("/api/auth/me")
def me(user: User = Depends(current_user)):
    return _user_out(user)


@app.get("/api/dashboard")
def dashboard(user: User = Depends(current_user), db: Session = Depends(get_db)):
    base = db.query(Scan).filter(Scan.user_id == user.id)
    by_risk = {
        risk: count
        for risk, count in base.with_entities(Scan.risk, func.count()).group_by(Scan.risk).all()
    }
    by_type = {
        scan_type: count
        for scan_type, count in base.with_entities(Scan.scan_type, func.count())
        .group_by(Scan.scan_type)
        .all()
    }
    daily_rows = (
        base.with_entities(
            func.date(Scan.created_at),
            func.count(),
            func.sum(case((Scan.risk == "HIGH", 1), else_=0)),
        )
        .group_by(func.date(Scan.created_at))
        .order_by(func.date(Scan.created_at))
        .all()
    )
    cutoff = date.today() - timedelta(days=29)
    last_30_days = []
    for day, count, high in daily_rows:
        if day is None:
            continue
        day_value = day if isinstance(day, date) else date.fromisoformat(str(day)[:10])
        if day_value >= cutoff:
            last_30_days.append(
                {"date": day_value.isoformat(), "scans": int(count), "high_risk": int(high or 0)}
            )
    avg_score = base.with_entities(func.avg(Scan.score)).scalar()
    recent = base.order_by(Scan.created_at.desc(), Scan.id.desc()).limit(5).all()
    return {
        # Existing keys kept for frontend compatibility.
        "total_scans": sum(by_risk.values()),
        "high_risk": by_risk.get("HIGH", 0),
        "medium_risk": by_risk.get("MEDIUM", 0),
        "low_risk": by_risk.get("LOW", 0),
        "recent": [scan_out(scan) for scan in recent],
        # Additive aggregation.
        "by_risk": {
            "HIGH": by_risk.get("HIGH", 0),
            "MEDIUM": by_risk.get("MEDIUM", 0),
            "LOW": by_risk.get("LOW", 0),
        },
        "by_type": by_type,
        "last_30_days": last_30_days,
        "avg_score": round(float(avg_score), 1) if avg_score is not None else 0.0,
    }


@app.post("/api/scans/url")
@limiter.limit("20/minute")
def scan_url(request: Request, payload: URLIn, user: User = Depends(current_user),
             db: Session = Depends(get_db)):
    try:
        data = analyzers.url_analysis(payload.url)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    return save_scan(db, user, data)


@app.post("/api/scans/email")
@limiter.limit("15/minute")
def scan_email(request: Request, payload: EmailIn, user: User = Depends(current_user),
               db: Session = Depends(get_db)):
    return save_scan(db, user, analyzers.email_analysis(payload.content, payload.headers))


@app.post("/api/scans/network")
@limiter.limit("10/minute")
def scan_network(request: Request, payload: NetworkIn, user: User = Depends(current_user),
                 db: Session = Depends(get_db)):
    try:
        data = analyzers.network_analysis(payload.scope)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    return save_scan(db, user, data)


@app.post("/api/scans/file")
@limiter.limit("10/minute")
async def scan_file(request: Request, file: UploadFile = File(...),
                    user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not file.filename or len(file.filename) > 200:
        raise HTTPException(400, "Invalid filename")
    # Chunked read with a hard cap; the file is never written to disk.
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > settings.max_upload_bytes:
            raise HTTPException(413, "File exceeds configured upload limit")
        chunks.append(chunk)
    data = b"".join(chunks)
    if not data:
        raise HTTPException(400, "Empty file")
    safe_name = file.filename.replace("\\", "/").split("/")[-1]
    return save_scan(db, user, analyzers.file_analysis(data, safe_name))


@app.get("/api/scans")
def scans(limit: int = Query(100, ge=1, le=100), offset: int = Query(0, ge=0),
          user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = (
        db.query(Scan)
        .filter(Scan.user_id == user.id)
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return [scan_out(scan) for scan in rows]


@app.get("/api/scans/{scan_id}")
def scan_detail(scan_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == user.id).first()
    if not scan:
        raise HTTPException(404, "Report not found")
    try:
        stored = json.loads(scan.findings_json)
        if not isinstance(stored, dict):
            raise ValueError("stored findings are not an object")
    except (ValueError, TypeError):
        stored = {
            "type": scan.scan_type,
            "subject": scan.subject,
            "score": scan.score,
            "risk": scan.risk,
            "findings": [],
            "summary": "Stored report details could not be read.",
            "metadata": {},
        }
    return stored | scan_out(scan)


@app.delete("/api/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == user.id).first()
    if not scan:
        raise HTTPException(404, "Report not found")
    _audit(db, user.id, "scan.delete", f"scan:{scan.id}", f"type={scan.scan_type}")
    db.delete(scan)
    db.commit()
    return Response(status_code=204)


@app.post("/api/assistant")
@limiter.limit("10/minute")
def assistant(request: Request, payload: AssistantIn, user: User = Depends(current_user),
              db: Session = Depends(get_db)):
    """Rule-based helper. No AI model is connected and nothing is sent to an
    external service; the response is labelled mode="rule-based"."""
    return assistant_reply(payload.message, db, user)


@app.get("/api/admin/overview")
def admin_overview(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                   admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    accounts = (
        db.query(User).order_by(User.id.desc()).offset(offset).limit(limit).all()
    )
    return {
        "users": db.query(User).count(),
        "scans": db.query(Scan).count(),
        "high_risk_scans": db.query(Scan).filter(Scan.risk == "HIGH").count(),
        "accounts": [
            {
                "id": account.id,
                "email": account.email,
                "name": account.name,
                "role": account.role,
                "is_active": bool(account.is_active),
                "created_at": account.created_at.isoformat() if account.created_at else None,
                "last_login_at": account.last_login_at.isoformat()
                if account.last_login_at
                else None,
            }
            for account in accounts
        ],
        "limit": limit,
        "offset": offset,
    }


@app.patch("/api/admin/users/{user_id}")
def admin_update_user(user_id: int, payload: AdminUserPatch,
                      admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(404, "User not found")
    if target.id == admin.id and (payload.is_active is False or payload.role == "user"):
        raise HTTPException(400, "You cannot disable or demote yourself")
    admin_count = db.query(User).filter(User.role == "admin", User.is_active.is_(True)).count()
    if target.role == "admin" and target.is_active and admin_count <= 1 and (
        payload.role == "user" or payload.is_active is False
    ):
        raise HTTPException(400, "Cannot demote or disable the last active admin")

    changes: list[str] = []
    if payload.is_active is not None and payload.is_active != bool(target.is_active):
        target.is_active = payload.is_active
        # Revoke existing sessions immediately on disable (and keep old tokens
        # dead after a later re-enable).
        target.token_version = (target.token_version or 0) + 1
        changes.append(f"is_active={payload.is_active}")
    if payload.role is not None and payload.role != target.role:
        target.role = payload.role
        target.token_version = (target.token_version or 0) + 1
        changes.append(f"role={payload.role}")
    if changes:
        _audit(db, admin.id, "admin.update_user", f"user:{target.id}", ", ".join(changes))
        db.commit()
        db.refresh(target)
    return _user_out(target)
