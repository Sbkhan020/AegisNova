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
