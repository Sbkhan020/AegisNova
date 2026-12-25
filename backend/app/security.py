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
    try:
        ok = password_hash.verify(password, hashed or _DUMMY_HASH)
    except Exception:
        return False
    return bool(ok) and hashed is not None


def create_token(user: Any, role: str | None = None, token_version: int | None = None) -> str:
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
        "exp": now + timedelta(minutes=settings.access_token_minutes),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=ALGORITHM)


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(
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
        )


# ---------------------------------------------------------------------------
# Single-use auth tokens (password reset / email verification) and TOTP MFA.
# Stdlib only: hashlib/secrets for tokens, hmac/base32 for RFC 6238 TOTP.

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


def verify_totp(secret: str | None, code: str | None, window: int = 1) -> bool:
    """Accept the current step plus/minus ``window`` steps for clock drift."""
    if not secret or not code:
        return False
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    now = _time.time()
    try:
        return any(
            hmac.compare_digest(totp_code(secret, at=now + step * 30), cleaned)
            for step in range(-window, window + 1)
        )
    except Exception:
        return False


def generate_recovery_codes(count: int = 8) -> list[str]:
    return [
        f"{secrets.token_hex(4)}-{secrets.token_hex(4)}" for _ in range(count)
    ]


def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode("utf-8")).hexdigest()
