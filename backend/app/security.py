import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from fastapi import HTTPException, status
from pwdlib import PasswordHash

from .config import settings

password_hash = PasswordHash.recommended()  # Argon2id
ALGORITHM = "HS256"
ISSUER = "aegisnova-api"
AUDIENCE = "aegisnova-web"

# Precomputed hash so that a login attempt for an unknown email costs the same
# Argon2 verification as a real account (removes the timing enumeration oracle).
_DUMMY_HASH = password_hash.hash(secrets.token_urlsafe(32))


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(password: str, hashed: str | None) -> bool:
    """Verify against `hashed`; when None (unknown email) verify against a dummy
    hash so timing matches, but always return False."""
    return verify_password_and_update(password, hashed)[0]


def verify_password_and_update(
    password: str, hashed: str | None
) -> tuple[bool, str | None]:
    """Like verify_password, plus a replacement hash when the stored one uses
    outdated Argon2 parameters, so login can transparently upgrade it."""
    try:
        ok, updated = password_hash.verify_and_update(password, hashed or _DUMMY_HASH)
    except Exception:
        return False, None
    if not ok or hashed is None:
        return False, None
    return True, updated


def create_token(
    user: Any,
    role: str | None = None,
    token_version: int | None = None,
    session_id: str | None = None,
) -> str:
    """Create a JWT for a User object. The legacy create_token(user_id, role)
    call shape is still accepted for compatibility."""
    if hasattr(user, "id"):
        user_id = user.id
        role = user.role if role is None else role
        token_version = getattr(user, "token_version", 0) if token_version is None else token_version
    else:
        user_id = user
        token_version = 0 if token_version is None else token_version
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "role": role,
        # Token version: bumping User.token_version (logout, admin disable,
        # password change) immediately revokes every previously issued token.
        "tv": token_version,
        "jti": uuid.uuid4().hex,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(minutes=settings.access_token_minutes),
        # Explicit type so an access token can never be confused with any
        # other JWT this service might issue later.
        "typ": "access",
    }
    if session_id:
        # Refresh-session family; revoking that family (logout, reuse
        # detection, session list) also invalidates this access token.
        payload["sid"] = session_id
    return jwt.encode(payload, settings.secret_key, algorithm=ALGORITHM)


def decode_token(token: str) -> dict:
    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[ALGORITHM],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["sub", "exp", "iat", "jti", "tv", "iss", "aud"]},
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
        ) from None
    # Tokens issued before round 3 have no typ/nbf/sid and stay valid until
    # they expire or token_version moves; a typ that is present must match.
    if payload.get("typ", "access") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
        )
    return payload


# ---------------------------------------------------------------------------
# Opaque tokens (refresh / password reset / email verification) and TOTP MFA.
# hashlib/secrets for tokens, hmac/base32 for RFC 6238 TOTP, Fernet
# (cryptography) for MFA secrets at rest.

import base64
import hashlib
import hmac
import struct
import time as _time


def generate_auth_token() -> str:
    """High-entropy URL-safe token; only its hash is ever stored."""
    return secrets.token_urlsafe(32)


def hash_auth_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_refresh_token() -> str:
    """384-bit opaque refresh token; only its SHA-256 hash is stored, so a
    database leak does not hand out usable sessions. A fast hash is correct
    here (unlike passwords) because the token itself is high-entropy."""
    return secrets.token_urlsafe(48)


def hash_refresh_token(token: str) -> str:
    return hash_auth_token(token)


def generate_totp_secret() -> str:
    """160-bit secret, base32-encoded as authenticator apps expect."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret: str, at: float | None = None, digits: int = 6, period: int = 30) -> str:
    padded = secret.upper() + "=" * (-len(secret) % 8)
    key = base64.b32decode(padded)
    counter = int((at if at is not None else _time.time()) // period)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10**digits)).zfill(digits)


def verify_totp_step(
    secret: str | None, code: str | None, window: int = 1
) -> int | None:
    """Return the matched TOTP time-step, or None.

    Accepts the current step plus/minus ``window`` steps for clock drift.
    Callers persist the returned step and reject codes at or before it, so
    a code cannot be replayed inside its validity window."""
    if not secret or not code:
        return None
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return None
    now = _time.time()
    try:
        for step in range(-window, window + 1):
            at = now + step * 30
            if hmac.compare_digest(totp_code(secret, at=at), cleaned):
                return int(at // 30)
    except Exception:
        return None
    return None


def verify_totp(secret: str | None, code: str | None, window: int = 1) -> bool:
    return verify_totp_step(secret, code, window) is not None


def generate_recovery_codes(count: int = 8) -> list[str]:
    return [
        f"{secrets.token_hex(4)}-{secrets.token_hex(4)}" for _ in range(count)
    ]


def hash_recovery_code(code: str) -> str:
    # 64-bit random codes; a fast hash is safe against offline guessing and
    # keeps login from running Argon2 once per stored code.
    return hashlib.sha256(code.strip().lower().encode("utf-8")).hexdigest()


# --- MFA secret encryption at rest -----------------------------------------
# Fernet (AES-128-CBC + HMAC-SHA256) with a key derived from SECRET_KEY via
# HKDF, domain-separated from JWT signing. Rotating SECRET_KEY therefore
# also invalidates stored MFA secrets (users re-enroll) — same blast radius
# as sessions, documented in docs/DEPLOYMENT.md. Stored form: "enc:v1:<token>".

_MFA_ENC_PREFIX = "enc:v1:"


def _mfa_fernet():
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"aegisnova-mfa-secret-v1",
    ).derive(settings.secret_key.encode("utf-8"))
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt_mfa_secret(secret: str) -> str:
    return _MFA_ENC_PREFIX + _mfa_fernet().encrypt(secret.encode("ascii")).decode("ascii")


def decrypt_mfa_secret(stored: str | None) -> str | None:
    """Plaintext secret for a stored value, or None if undecryptable.

    Values without the prefix are pre-round-3 plaintext rows; they are
    returned as-is so existing MFA keeps working, and callers re-encrypt
    them on next successful use."""
    if not stored:
        return None
    if not stored.startswith(_MFA_ENC_PREFIX):
        return stored
    try:
        return _mfa_fernet().decrypt(
            stored[len(_MFA_ENC_PREFIX):].encode("ascii")
        ).decode("ascii")
    except Exception:
        return None


def is_encrypted_mfa_secret(stored: str | None) -> bool:
    return bool(stored) and stored.startswith(_MFA_ENC_PREFIX)
