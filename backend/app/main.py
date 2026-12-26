import hmac
import json
import logging
import re
import time
import uuid
from datetime import date, datetime, timedelta, timezone

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import case, func, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import analyzers, threat_intel
from .assistant import assistant_reply
from .mailer import send_email
from .reports import build_report_pdf, report_lines
from .config import settings
from .db import SessionLocal, ensure_schema, get_db
from .models import (
    AuditLog, AuthToken, LearningProgress, RefreshSession, Scan, ThreatIntelCheck, User,
)
from .schemas import (
    AdminUserPatch, AssistantIn, EmailIn, LearningProgressIn, LoginIn, LogoutIn,
    MfaCodeIn, MfaDisableIn, NetworkIn, PasswordResetConfirmIn,
    PasswordResetRequestIn, RefreshIn, RegisterIn, ThreatIntelLookupIn, URLIn,
    VerifyEmailIn, VerifyEmailRequestIn,
)
from .security import (
    create_token, decode_token, decrypt_mfa_secret, encrypt_mfa_secret,
    generate_auth_token, generate_recovery_codes, generate_refresh_token,
    generate_totp_secret, hash_auth_token, hash_password, hash_recovery_code,
    hash_refresh_token, is_encrypted_mfa_secret, verify_password,
    verify_password_and_update, verify_totp_step,
)

log = logging.getLogger("aegisnova")

MAX_FAILED_LOGINS = 10
LOCKOUT_MINUTES = 15

# Rate limits are per-IP; behind a reverse proxy run uvicorn with
# --proxy-headers --forwarded-allow-ips=<proxy> so buckets are per client,
# and set REDIS_URL so limits are shared across workers. Without REDIS_URL
# storage is per-process memory: correct for a single dev process, but each
# worker gets its own buckets (admin health reports which is in use). If
# Redis is configured but unreachable, slowapi falls back to in-memory
# limits instead of failing every request — degraded, not disabled.
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=settings.redis_url or "memory://",
    enabled=settings.rate_limit_enabled,
    in_memory_fallback_enabled=bool(settings.redis_url),
)
if settings.environment == "production" and not settings.redis_url:
    log.warning(
        "REDIS_URL is not set: rate limits are per-process in-memory and are "
        "NOT shared across workers. Set REDIS_URL for multi-worker deployments."
    )
app = FastAPI(
    title=settings.app_name,
    version="1.2.0",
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
    expose_headers=["X-Request-ID", "Content-Disposition"],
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
        if not _db.query(User).filter(User.role.in_(("admin","super_admin"))).first():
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
    sid = payload.get("sid")
    if sid:
        # Access tokens bound to a refresh-session family die with it
        # (per-session logout/revoke, refresh-reuse detection). Legacy
        # tokens without sid rely on token_version alone until they expire.
        active = (
            db.query(RefreshSession.id)
            .filter(
                RefreshSession.family_id == sid,
                RefreshSession.user_id == user.id,
                RefreshSession.revoked_at.is_(None),
                RefreshSession.expires_at > datetime.now(timezone.utc),
            )
            .first()
        )
        if not active:
            raise HTTPException(401, "Session no longer valid")
    return user


def admin_user(user: User = Depends(current_user)) -> User:
    if user.role not in ("admin","super_admin"):
        raise HTTPException(403, "Administrator access required")
    return user


from .master import make_router as _make_master_router
app.include_router(_make_master_router(current_user))


def _audit(db: Session, actor_id: int | None, action: str, target: str, detail: str = "") -> None:
    db.add(AuditLog(actor_id=actor_id, action=action, target=target, detail=detail[:500]))


def _user_out(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "role": user.role,
        "is_active": bool(user.is_active),
        "is_verified": bool(getattr(user, "is_verified", False)),
        "mfa_enabled": bool(getattr(user, "mfa_enabled", False)),
    }


def _aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:  # SQLite returns naive
        return value.replace(tzinfo=timezone.utc)
    return value


def _issue_auth_token(db: Session, user: User, purpose: str, hours: int) -> str:
    """Create a hashed single-use token, superseding unused ones of the
    same purpose. Returns the plaintext (sent by email / dev response only)."""
    now = datetime.now(timezone.utc)
    for old in (
        db.query(AuthToken)
        .filter(AuthToken.user_id == user.id, AuthToken.purpose == purpose,
                AuthToken.used_at.is_(None))
        .all()
    ):
        old.used_at = now
    token = generate_auth_token()
    db.add(AuthToken(
        user_id=user.id, purpose=purpose, token_hash=hash_auth_token(token),
        expires_at=now + timedelta(hours=hours),
    ))
    return token


def _consume_auth_token(db: Session, token: str, purpose: str) -> User | None:
    row = (
        db.query(AuthToken)
        .filter(AuthToken.token_hash == hash_auth_token(token),
                AuthToken.purpose == purpose, AuthToken.used_at.is_(None))
        .first()
    )
    now = datetime.now(timezone.utc)
    if not row or (_aware(row.expires_at) or now) <= now:
        return None
    user = db.get(User, row.user_id)
    if not user or not user.is_active:
        return None
    # Atomic claim: two concurrent redemptions of the same link cannot both
    # succeed — only the UPDATE that flips used_at from NULL wins.
    claimed = (
        db.query(AuthToken)
        .filter(AuthToken.id == row.id, AuthToken.used_at.is_(None))
        .update({"used_at": now}, synchronize_session=False)
    )
    if claimed != 1:
        return None
    db.expire(row)
    return user


def _send_token_email(user: User, purpose: str, token: str) -> None:
    base = settings.app_base_url.rstrip("/")
    if purpose == "password_reset":
        subject = "AegisNova password reset"
        body = (
            "A password reset was requested for your AegisNova account.\n\n"
            f"Reset it here (link expires in 1 hour): {base}/reset-password?token={token}\n\n"
            "If you did not request this, ignore this email; your password is unchanged."
        )
    else:
        subject = "Verify your AegisNova email"
        body = (
            "Welcome to AegisNova. Verify your email address:\n\n"
            f"{base}/verify-email?token={token}\n\n"
            "The link expires in 48 hours."
        )
    send_email(user.email, subject, body)


def _check_mfa_code(db: Session, user: User, code: str | None) -> bool:
    """TOTP or single-use recovery code. Recovery codes are consumed.

    TOTP codes are single-use too: the accepted time-step is persisted and
    any code at or before it is a replay. A legacy plaintext secret is
    re-encrypted after its first successful use."""
    if not code:
        return False
    secret = decrypt_mfa_secret(user.mfa_secret)
    step = verify_totp_step(secret, code)
    if step is not None:
        if step <= (user.mfa_last_timestep or 0):
            return False  # replay of an already-accepted code
        user.mfa_last_timestep = step
        if secret and not is_encrypted_mfa_secret(user.mfa_secret):
            user.mfa_secret = encrypt_mfa_secret(secret)
        return True
    try:
        hashes = json.loads(user.mfa_recovery_hashes or "[]")
    except ValueError:
        hashes = []
    digest = hash_recovery_code(code)
    # Constant-time comparison per stored hash (they are hashes of random
    # codes, but there is no reason to leak match position via timing).
    matched = next((h for h in hashes if hmac.compare_digest(h, digest)), None)
    if matched is not None:
        hashes.remove(matched)
        user.mfa_recovery_hashes = json.dumps(hashes)
        return True
    return False


def _revoke_refresh_sessions(
    db: Session, user_id: int, *, family_id: str | None = None,
    except_family_id: str | None = None,
) -> int:
    """Revoke active refresh rows (all, one family, or all-but-one)."""
    now = datetime.now(timezone.utc)
    query = db.query(RefreshSession).filter(
        RefreshSession.user_id == user_id, RefreshSession.revoked_at.is_(None)
    )
    if family_id:
        query = query.filter(RefreshSession.family_id == family_id)
    if except_family_id:
        query = query.filter(RefreshSession.family_id != except_family_id)
    return query.update({"revoked_at": now}, synchronize_session=False)


def _issue_session(
    db: Session, user: User, request: Request | None,
    *, family_id: str | None = None, expires_at: datetime | None = None,
) -> tuple[str, RefreshSession]:
    """Create a refresh-session row; returns (plaintext token, row)."""
    now = datetime.now(timezone.utc)
    token = generate_refresh_token()
    row = RefreshSession(
        user_id=user.id,
        family_id=family_id or str(uuid.uuid4()),
        token_hash=hash_refresh_token(token),
        user_agent=(request.headers.get("user-agent", "")[:300] if request else ""),
        ip_address=((request.client.host if request and request.client else "")[:64]),
        created_at=now,
        last_used_at=now,
        expires_at=expires_at or (now + timedelta(days=settings.refresh_token_days)),
    )
    db.add(row)
    db.flush()
    return token, row


def _auth_out(db: Session, user: User, request: Request | None = None,
              session: RefreshSession | None = None,
              refresh_token: str | None = None) -> dict:
    """Access + refresh token pair. Creates a new session family unless an
    existing (rotated) session row/token are passed in. Caller commits."""
    if session is None:
        refresh_token, session = _issue_session(db, user, request)
    return {
        "access_token": create_token(user, session_id=session.family_id),
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": settings.access_token_minutes * 60,
        "refresh_expires_at": _aware(session.expires_at).isoformat()
        if session.expires_at else None,
        "user": _user_out(user),
    }


def _record_failed_login(db: Session, user: User, now: datetime, detail: str) -> None:
    """Count a failed password *or MFA* attempt toward account lockout.

    failed_logins is deliberately not reset when the lock engages: after
    the lock expires, one more failure re-locks immediately instead of
    granting a fresh batch of guesses. A successful login resets it."""
    _audit(db, user.id, "auth.login_failed", f"user:{user.id}", detail)
    user.failed_logins = (user.failed_logins or 0) + 1
    if user.failed_logins >= MAX_FAILED_LOGINS:
        user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
        _audit(db, user.id, "auth.lockout", f"user:{user.id}",
               f"Locked for {LOCKOUT_MINUTES} minutes after repeated failures")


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
    verify_token = _issue_auth_token(db, user, "email_verify", hours=48)
    db.commit()
    _send_token_email(user, "email_verify", verify_token)
    if settings.require_email_verification and not user.is_verified:
        # No usable session until the address is verified.
        body = {"status": "verification_required", "user": _user_out(user),
                "message": "Check your email to verify your account before signing in."}
    else:
        body = _auth_out(db, user, request)
        db.commit()
    if settings.environment == "development":
        # Local testing only; never present in production.
        body["dev_verification_token"] = verify_token
    return body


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
    # verify_password_and_update runs a dummy Argon2 check for unknown
    # emails so the response time does not reveal whether the account exists.
    password_ok, upgraded_hash = verify_password_and_update(
        payload.password, user.password_hash if user else None
    )
    if not password_ok:
        if user:
            _record_failed_login(db, user, now, "Incorrect email or password")
        else:
            _audit(db, None, "auth.login_failed", "unknown",
                   "Incorrect email or password")
        db.commit()
        raise HTTPException(401, "Incorrect email or password")
    if not user.is_active:
        raise HTTPException(401, "Incorrect email or password")
    if settings.require_email_verification and not user.is_verified:
        raise HTTPException(403, "email_not_verified")
    if user.mfa_enabled:
        if not payload.mfa_code:
            raise HTTPException(401, "mfa_required")
        if not _check_mfa_code(db, user, payload.mfa_code):
            # MFA guesses count toward lockout exactly like password guesses;
            # otherwise a stolen password allows unlimited TOTP brute force
            # up to the per-IP rate limit.
            _record_failed_login(db, user, now, "Invalid MFA code")
            db.commit()
            raise HTTPException(401, "Invalid MFA code")
    if upgraded_hash:
        user.password_hash = upgraded_hash  # Argon2 parameter upgrade
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    body = _auth_out(db, user, request)
    db.commit()
    return body


@app.post("/api/auth/refresh")
@limiter.limit("10/minute")
def refresh(request: Request, payload: RefreshIn, db: Session = Depends(get_db)):
    """Rotate a refresh token: the presented token is revoked and a new
    access+refresh pair in the same session family is issued.

    Presenting an already-rotated token means it was copied (the legitimate
    client holds the replacement), so the whole family is revoked and the
    user must sign in again. Family expiry is absolute from sign-in."""
    now = datetime.now(timezone.utc)
    row = (
        db.query(RefreshSession)
        .filter(RefreshSession.token_hash == hash_refresh_token(payload.refresh_token))
        .first()
    )
    if not row:
        raise HTTPException(401, "Invalid or expired session")
    if row.revoked_at is not None:
        if row.replaced_by_id is not None:
            _revoke_refresh_sessions(db, row.user_id, family_id=row.family_id)
            _audit(db, row.user_id, "auth.refresh_reuse", f"user:{row.user_id}",
                   "Rotated refresh token presented again; session family revoked")
            db.commit()
        raise HTTPException(401, "Invalid or expired session")
    if (_aware(row.expires_at) or now) <= now:
        raise HTTPException(401, "Invalid or expired session")
    user = db.get(User, row.user_id)
    if not user or not user.is_active:
        _revoke_refresh_sessions(db, row.user_id, family_id=row.family_id)
        db.commit()
        raise HTTPException(401, "Invalid or expired session")
    if settings.require_email_verification and not user.is_verified:
        raise HTTPException(403, "email_not_verified")
    # Atomic claim so two concurrent refreshes of one token cannot both win;
    # the loser is indistinguishable from reuse and revokes the family.
    claimed = (
        db.query(RefreshSession)
        .filter(RefreshSession.id == row.id, RefreshSession.revoked_at.is_(None))
        .update({"revoked_at": now, "last_used_at": now}, synchronize_session=False)
    )
    if claimed != 1:
        db.rollback()
        _revoke_refresh_sessions(db, row.user_id, family_id=row.family_id)
        _audit(db, row.user_id, "auth.refresh_reuse", f"user:{row.user_id}",
               "Concurrent refresh-token reuse; session family revoked")
        db.commit()
        raise HTTPException(401, "Invalid or expired session")
    new_token, new_row = _issue_session(
        db, user, request, family_id=row.family_id, expires_at=_aware(row.expires_at)
    )
    db.query(RefreshSession).filter(RefreshSession.id == row.id).update(
        {"replaced_by_id": new_row.id}, synchronize_session=False
    )
    body = _auth_out(db, user, request, session=new_row, refresh_token=new_token)
    db.commit()
    return body


@app.post("/api/auth/logout")
def logout(payload: LogoutIn | None = None,
           user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Sign out.

    With ``{"refresh_token": ...}`` only that session family is revoked —
    its access tokens die via the sid check, other sessions stay signed in.
    With no body, the historical semantics are preserved for existing
    clients: every session is revoked (token_version bump + all refresh
    families)."""
    if payload and payload.refresh_token:
        row = (
            db.query(RefreshSession)
            .filter(
                RefreshSession.token_hash == hash_refresh_token(payload.refresh_token),
                RefreshSession.user_id == user.id,
            )
            .first()
        )
        if row:
            _revoke_refresh_sessions(db, user.id, family_id=row.family_id)
            _audit(db, user.id, "auth.logout", f"user:{user.id}",
                   "Single session revoked")
            db.commit()
            return {"status": "ok", "scope": "session"}
        # Unknown/other-account refresh token: fall through to revoke-all
        # rather than silently leaving sessions alive on a sign-out request.
    user.token_version = (user.token_version or 0) + 1
    _revoke_refresh_sessions(db, user.id)
    _audit(db, user.id, "auth.logout", f"user:{user.id}",
           "All sessions revoked (token version bumped)")
    db.commit()
    return {"status": "ok", "scope": "all"}


@app.get("/api/auth/me")
def me(user: User = Depends(current_user)):
    return _user_out(user)


_GENERIC_RESET = {
    "status": "ok",
    "message": "If an account exists for that email, password reset instructions have been sent.",
}


@app.post("/api/auth/password-reset/request")
@limiter.limit("5/minute")
def password_reset_request(request: Request, payload: PasswordResetRequestIn,
                           db: Session = Depends(get_db)):
    """Always generic: never reveals whether the email is registered."""
    user = db.query(User).filter(
        User.email == str(payload.email).lower().strip(), User.is_active.is_(True)
    ).first()
    body = dict(_GENERIC_RESET)
    if user:
        token = _issue_auth_token(db, user, "password_reset", hours=1)
        _audit(db, user.id, "auth.password_reset_requested", f"user:{user.id}")
        db.commit()
        _send_token_email(user, "password_reset", token)
        if settings.environment == "development":
            body["dev_reset_token"] = token  # local testing only, never production
    return body


@app.post("/api/auth/password-reset/confirm")
@limiter.limit("5/minute")
def password_reset_confirm(request: Request, payload: PasswordResetConfirmIn,
                           db: Session = Depends(get_db)):
    user = _consume_auth_token(db, payload.token, "password_reset")
    if not user:
        db.rollback()
        raise HTTPException(400, "Reset link is invalid or has expired")
    user.password_hash = hash_password(payload.new_password)
    user.token_version = (user.token_version or 0) + 1  # revoke all access tokens
    _revoke_refresh_sessions(db, user.id)  # ...and every refresh family
    # Any other outstanding reset/verify links die with the password change.
    db.query(AuthToken).filter(
        AuthToken.user_id == user.id, AuthToken.used_at.is_(None)
    ).update({"used_at": datetime.now(timezone.utc)}, synchronize_session=False)
    user.failed_logins = 0
    user.locked_until = None
    _audit(db, user.id, "auth.password_reset", f"user:{user.id}", "Sessions revoked")
    db.commit()
    return {"status": "ok", "message": "Password updated. Sign in with your new password."}


@app.post("/api/auth/verify-email/request")
@limiter.limit("5/minute")
def verify_email_request(request: Request, payload: VerifyEmailRequestIn,
                         db: Session = Depends(get_db)):
    user = db.query(User).filter(
        User.email == str(payload.email).lower().strip(), User.is_active.is_(True)
    ).first()
    body = {"status": "ok",
            "message": "If an unverified account exists for that email, a verification link has been sent."}
    if user and not user.is_verified:
        token = _issue_auth_token(db, user, "email_verify", hours=48)
        db.commit()
        _send_token_email(user, "email_verify", token)
        if settings.environment == "development":
            body["dev_verification_token"] = token
    return body


@app.post("/api/auth/verify-email")
@limiter.limit("10/minute")
def verify_email(request: Request, payload: VerifyEmailIn, db: Session = Depends(get_db)):
    user = _consume_auth_token(db, payload.token, "email_verify")
    if not user:
        db.rollback()
        raise HTTPException(400, "Verification link is invalid or has expired")
    user.is_verified = True
    _audit(db, user.id, "auth.email_verified", f"user:{user.id}")
    db.commit()
    return {"status": "ok", "user": _user_out(user)}


@app.get("/api/auth/mfa")
def mfa_status(user: User = Depends(current_user)):
    return {"enabled": bool(user.mfa_enabled),
            "setup_pending": bool(user.mfa_pending_secret) and not user.mfa_enabled}


@app.post("/api/auth/mfa/setup")
@limiter.limit("5/minute")
def mfa_setup(request: Request, user: User = Depends(current_user),
              db: Session = Depends(get_db)):
    if user.mfa_enabled:
        raise HTTPException(400, "MFA is already enabled; disable it before setting up again")
    secret = generate_totp_secret()
    user.mfa_pending_secret = encrypt_mfa_secret(secret)
    db.commit()
    label = f"AegisNova:{user.email}"
    otpauth = (
        f"otpauth://totp/{label}?secret={secret}&issuer=AegisNova"
        "&algorithm=SHA1&digits=6&period=30"
    )
    return {"secret": secret, "otpauth_url": otpauth,
            "message": "Add this secret to your authenticator app, then confirm with a code."}


@app.post("/api/auth/mfa/enable")
@limiter.limit("10/minute")
def mfa_enable(request: Request, payload: MfaCodeIn,
               creds: HTTPAuthorizationCredentials | None = Depends(bearer),
               user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.mfa_enabled:
        raise HTTPException(400, "MFA is already enabled")
    if not user.mfa_pending_secret:
        raise HTTPException(400, "Start MFA setup first")
    pending = decrypt_mfa_secret(user.mfa_pending_secret)
    step = verify_totp_step(pending, payload.code)
    if step is None:
        raise HTTPException(400, "Invalid MFA code")
    # Store encrypted (also upgrades a legacy plaintext pending secret) and
    # burn the enabling code so it cannot be replayed at first MFA login.
    user.mfa_secret = encrypt_mfa_secret(pending)
    user.mfa_pending_secret = None
    user.mfa_last_timestep = step
    user.mfa_enabled = True
    # Sessions opened before MFA existed must re-authenticate with it;
    # the current session (which just proved possession) stays.
    current_sid = decode_token(creds.credentials).get("sid") if creds else None
    _revoke_refresh_sessions(db, user.id, except_family_id=current_sid)
    recovery = generate_recovery_codes()
    user.mfa_recovery_hashes = json.dumps([hash_recovery_code(c) for c in recovery])
    _audit(db, user.id, "auth.mfa_enabled", f"user:{user.id}")
    db.commit()
    return {"status": "ok", "mfa_enabled": True, "recovery_codes": recovery,
            "message": "Store these recovery codes safely; each works once and they will not be shown again."}


@app.post("/api/auth/mfa/disable")
@limiter.limit("10/minute")
def mfa_disable(request: Request, payload: MfaDisableIn,
                creds: HTTPAuthorizationCredentials | None = Depends(bearer),
                user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not user.mfa_enabled:
        raise HTTPException(400, "MFA is not enabled")
    if not verify_password(payload.password, user.password_hash):
        raise HTTPException(401, "Incorrect password")
    if not _check_mfa_code(db, user, payload.code):
        db.rollback()
        raise HTTPException(401, "Invalid MFA code")
    user.mfa_enabled = False
    user.mfa_secret = None
    user.mfa_pending_secret = None
    user.mfa_last_timestep = 0
    user.mfa_recovery_hashes = "[]"
    current_sid = decode_token(creds.credentials).get("sid") if creds else None
    _revoke_refresh_sessions(db, user.id, except_family_id=current_sid)
    _audit(db, user.id, "auth.mfa_disabled", f"user:{user.id}")
    db.commit()
    return {"status": "ok", "mfa_enabled": False}


@app.get("/api/auth/sessions")
def sessions(creds: HTTPAuthorizationCredentials | None = Depends(bearer),
             user: User = Depends(current_user), db: Session = Depends(get_db)):
    """List the account's live sign-in sessions (refresh-token families).

    Only active, unexpired families are shown; ``current`` marks the family
    this access token belongs to. Legacy access tokens without a sid have
    no current family."""
    payload = decode_token(creds.credentials) if creds else {}
    current_sid = payload.get("sid")
    now = datetime.now(timezone.utc)
    rows = (
        db.query(RefreshSession)
        .filter(
            RefreshSession.user_id == user.id,
            RefreshSession.revoked_at.is_(None),
            RefreshSession.expires_at > now,
        )
        .order_by(RefreshSession.created_at.desc(), RefreshSession.id.desc())
        .all()
    )
    listed = [{
        "id": row.family_id,
        "current": row.family_id == current_sid,
        "user_agent": row.user_agent,
        "ip_address": row.ip_address,
        "created_at": _aware(row.created_at).isoformat() if row.created_at else None,
        "last_used_at": _aware(row.last_used_at).isoformat() if row.last_used_at else None,
        "expires_at": _aware(row.expires_at).isoformat() if row.expires_at else None,
    } for row in rows]
    listed.sort(key=lambda item: not item["current"])  # current first
    return {
        "token_version": user.token_version,
        "sessions": listed,
        "note": "Each session is a refresh-token family; revoking one also "
                "invalidates its access tokens. revoke-all signs out everywhere.",
    }


@app.delete("/api/auth/sessions/{family_id}")
def revoke_session(family_id: str, user: User = Depends(current_user),
                   db: Session = Depends(get_db)):
    """Revoke one of the caller's sessions. Other accounts' families 404."""
    exists = (
        db.query(RefreshSession.id)
        .filter(RefreshSession.family_id == family_id,
                RefreshSession.user_id == user.id)
        .first()
    )
    if not exists:
        raise HTTPException(404, "Session not found")
    _revoke_refresh_sessions(db, user.id, family_id=family_id)
    _audit(db, user.id, "auth.session_revoked", f"user:{user.id}",
           "Single session revoked from session list")
    db.commit()
    return {"status": "ok"}


@app.post("/api/auth/sessions/revoke-all")
def revoke_all_sessions(user: User = Depends(current_user), db: Session = Depends(get_db)):
    user.token_version = (user.token_version or 0) + 1
    _revoke_refresh_sessions(db, user.id)
    _audit(db, user.id, "auth.sessions_revoked", f"user:{user.id}",
           "All sessions revoked (token version bumped)")
    db.commit()
    return {"status": "ok", "token_version": user.token_version}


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
    # 14-day trend with zero-filled days (real DB aggregation, no placeholders).
    counts_by_day = {entry["date"]: entry for entry in last_30_days}
    today = date.today()
    trends_14d = []
    for offset in range(13, -1, -1):
        day = today - timedelta(days=offset)
        entry = counts_by_day.get(day.isoformat(), {})
        trends_14d.append({"date": day.isoformat(),
                           "scans": entry.get("scans", 0),
                           "high_risk": entry.get("high_risk", 0)})
    def _recent_of(scan_type: str, limit: int = 5) -> list[dict]:
        rows = (base.filter(Scan.scan_type == scan_type)
                .order_by(Scan.created_at.desc(), Scan.id.desc()).limit(limit).all())
        return [scan_out(row) for row in rows]
    high_recent = (base.filter(Scan.risk == "HIGH")
                   .order_by(Scan.created_at.desc(), Scan.id.desc()).limit(10).all())
    notifications = [{
        "id": f"scan-{scan.id}",
        "severity": "high",
        "title": "High-risk scan detected",
        "message": f"{scan.scan_type} scan scored {scan.score}/100 (HIGH): {scan.subject[:120]}",
        "scan_id": scan.id,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    } for scan in high_recent]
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
        "trends_14d": trends_14d,
        "recent_by_type": {
            "phishing": _recent_of("email"),
            "email": _recent_of("email"),
            "url": _recent_of("url"),
            "file": _recent_of("file"),
            "network": _recent_of("network"),
        },
        "recent_phishing": _recent_of("email"),
        "recent_url": _recent_of("url"),
        "recent_file": _recent_of("file"),
        "notifications": notifications,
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
                    check_reputation: bool = Form(False),
                    user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Analyse an uploaded file in memory (never stored/executed).

    Hash reputation is opt-in consent: only when the client explicitly
    sends check_reputation=true is the SHA-256 hash (never the file
    itself, never its name) sent to configured threat-intel providers."""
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
    result = analyzers.file_analysis(data, safe_name)
    if check_reputation:
        reputation = threat_intel.lookup("hash", result["metadata"]["sha256"])
        result["metadata"]["hash_reputation"] = {
            "checked": True,
            "opt_in_required": True,
            "consent": "explicit check_reputation=true; only the SHA-256 "
                       "hash was sent, never the file",
            "verdict": reputation["verdict"],
            "available": reputation["available"],
            "providers": reputation["providers"],
            "checked_at": reputation["checked_at"],
        }
        for provider in reputation["providers"]:
            db.add(ThreatIntelCheck(provider=provider["provider"], kind="hash",
                                    status=provider["status"]))
        db.commit()
    return save_scan(db, user, result)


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


def _owned_or_admin_scan(scan_id: int, user: User, db: Session) -> Scan:
    scan = db.get(Scan, scan_id)
    # 404 (not 403) for other users' scans so existence is not leaked.
    if not scan or (scan.user_id != user.id and user.role != "admin"):
        raise HTTPException(404, "Report not found")
    return scan


def _report_dict(scan: Scan) -> dict:
    try:
        stored = json.loads(scan.findings_json)
        if not isinstance(stored, dict):
            raise ValueError("stored findings are not an object")
    except (ValueError, TypeError):
        stored = {"findings": [], "summary": "Stored report details could not be read.",
                  "metadata": {}}
    return {
        "report": "AegisNova scan report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan": stored | scan_out(scan),
        "disclaimer": "Heuristic indicator score only — not a probability and not an "
                      "antivirus verdict. Verify suspicious senders/links through an "
                      "official channel before acting.",
    }


@app.get("/api/scans/{scan_id}/report.json")
def scan_report_json(scan_id: int, user: User = Depends(current_user),
                     db: Session = Depends(get_db)):
    return _report_dict(_owned_or_admin_scan(scan_id, user, db))


@app.get("/api/scans/{scan_id}/report.pdf")
def scan_report_pdf(scan_id: int, user: User = Depends(current_user),
                    db: Session = Depends(get_db)):
    scan = _owned_or_admin_scan(scan_id, user, db)
    pdf = build_report_pdf(report_lines(_report_dict(scan)))
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="aegisnova-scan-{scan.id}.pdf"'},
    )


@app.delete("/api/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == user.id).first()
    if not scan:
        raise HTTPException(404, "Report not found")
    _audit(db, user.id, "scan.delete", f"scan:{scan.id}", f"type={scan.scan_type}")
    db.delete(scan)
    db.commit()
    return Response(status_code=204)


@app.get("/api/threat-intel/status")
def threat_intel_status(user: User = Depends(current_user), db: Session = Depends(get_db)):
    providers = {}
    configured = {
        "virustotal": bool(settings.virustotal_api_key.strip()),
        "urlhaus": bool(settings.urlhaus_auth_key.strip()),
        "phishtank": bool(settings.phishtank_api_key.strip()),
    }
    for name in threat_intel.PROVIDERS:
        last = (
            db.query(ThreatIntelCheck)
            .filter(ThreatIntelCheck.provider == name)
            .order_by(ThreatIntelCheck.checked_at.desc(), ThreatIntelCheck.id.desc())
            .first()
        )
        info = threat_intel.PROVIDER_INFO[name]
        providers[name] = {
            "configured": configured[name],
            # "available" means configured; providers are not probed here
            # (probing would burn quota and could not prove a key works
            # without spending a lookup). Real per-lookup status/errors
            # come back from POST /api/threat-intel/lookup.
            "available": configured[name],
            "status": "configured" if configured[name] else "unavailable",
            "source": info["source"],
            "attribution": info["attribution"],
            "env_var": info["env_var"],
            "last_checked_at": last.checked_at.isoformat() if last and last.checked_at else None,
            "last_status": last.status if last else None,
        }
    return {"providers": providers,
            "note": "Unconfigured providers are unavailable; set their API key env vars "
                    "on the backend to enable. Status is configuration only — providers "
                    "are not probed and no indicator is sent by this endpoint."}


@app.post("/api/threat-intel/lookup")
@limiter.limit("10/minute")
def threat_intel_lookup(request: Request, payload: ThreatIntelLookupIn,
                        user: User = Depends(current_user), db: Session = Depends(get_db)):
    try:
        result = threat_intel.lookup(payload.kind, payload.value)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    for provider in result["providers"]:
        db.add(ThreatIntelCheck(provider=provider["provider"], kind=payload.kind,
                                status=provider["status"]))
    db.commit()
    return result


@app.get("/api/learning/progress")
def learning_progress(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = (db.query(LearningProgress).filter(LearningProgress.user_id == user.id)
            .order_by(LearningProgress.lesson_slug).all())
    progress = [{
        "lesson_slug": row.lesson_slug,
        "completed": bool(row.completed),
        "score": row.score,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    } for row in rows]
    return {
        "progress": progress,
        "completed_count": sum(1 for row in rows if row.completed),
        "tracked_count": len(rows),
    }


@app.post("/api/learning/progress")
def learning_progress_update(payload: LearningProgressIn,
                             user: User = Depends(current_user),
                             db: Session = Depends(get_db)):
    row = (db.query(LearningProgress)
           .filter(LearningProgress.user_id == user.id,
                   LearningProgress.lesson_slug == payload.lesson_slug)
           .first())
    if row is None:
        row = LearningProgress(user_id=user.id, lesson_slug=payload.lesson_slug)
        db.add(row)
    row.completed = payload.completed
    if payload.score is not None:
        row.score = payload.score
    row.updated_at = datetime.now(timezone.utc)
    try:
        db.commit()
    except IntegrityError:  # concurrent first-write for the same lesson
        db.rollback()
        row = (db.query(LearningProgress)
               .filter(LearningProgress.user_id == user.id,
                       LearningProgress.lesson_slug == payload.lesson_slug)
               .first())
        row.completed = payload.completed
        if payload.score is not None:
            row.score = payload.score
        db.commit()
    db.refresh(row)
    return {"lesson_slug": row.lesson_slug, "completed": bool(row.completed),
            "score": row.score,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None}


@app.post("/api/assistant")
@limiter.limit("10/minute")
def assistant(request: Request, payload: AssistantIn, user: User = Depends(current_user),
              db: Session = Depends(get_db)):
    """Nova assistant. With AI_API_KEY configured this calls the configured
    OpenAI-compatible provider (mode="ai"); otherwise, or on provider
    failure, the rule-based helper answers (mode="fallback")."""
    history = [turn.model_dump() for turn in payload.history]
    return assistant_reply(payload.message, db, user, history)


@app.get("/api/admin/health")
def admin_health(admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db.rollback()
        db_ok = False
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    failed_recent = (
        db.query(AuditLog)
        .filter(AuditLog.action == "auth.login_failed", AuditLog.created_at >= since)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(20)
        .all()
    )
    return {
        "status": "ok" if db_ok else "degraded",
        # Dialect/storage labels only — never connection strings or secrets.
        # "memory" rate limiting is per-process (not shared across workers);
        # "redis" is shared, with in-memory fallback if Redis is unreachable.
        "database": {"ok": db_ok, "dialect": db.bind.dialect.name if db.bind else "unknown"},
        "rate_limit": {
            "enabled": settings.rate_limit_enabled,
            "storage": settings.rate_limit_storage,
            "shared_across_workers": settings.rate_limit_storage == "redis",
        },
        "environment": settings.environment,
        "providers_configured": settings.provider_status,
        "counts": {
            "users": db.query(User).count(),
            "admins": db.query(User).filter(User.role.in_(("admin","super_admin"))).count(),
            "scans": db.query(Scan).count(),
            "high_risk_scans": db.query(Scan).filter(Scan.risk == "HIGH").count(),
            "mfa_enabled_users": db.query(User).filter(User.mfa_enabled.is_(True)).count(),
            "unverified_users": db.query(User).filter(User.is_verified.is_(False)).count(),
        },
        "failed_logins_24h": db.query(AuditLog).filter(
            AuditLog.action == "auth.login_failed", AuditLog.created_at >= since
        ).count(),
        "failed_logins_recent": [{
            "target": row.target,
            "detail": row.detail,
            "created_at": row.created_at.isoformat() if row.created_at else None,
        } for row in failed_recent],
    }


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
    # On PostgreSQL, lock the active-admin rows so two concurrent demotions
    # cannot both pass the last-admin check. SQLite serializes writers.
    admin_query = db.query(User).filter(User.role == "admin", User.is_active.is_(True))
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        admin_count = len(admin_query.with_for_update().all())
    else:
        admin_count = admin_query.count()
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
        # Disable/role change kills refresh families too, not just access
        # tokens, so a demoted/disabled account cannot mint new sessions.
        _revoke_refresh_sessions(db, target.id)
        _audit(db, admin.id, "admin.update_user", f"user:{target.id}", ", ".join(changes))
        db.commit()
        db.refresh(target)
    return _user_out(target)
