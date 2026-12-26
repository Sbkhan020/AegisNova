import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

# Small built-in denylist of extremely common passwords. This is a floor, not
# a breached-password service; length + uniqueness guidance lives in the UI.
_COMMON_PASSWORDS = {
    "password123",
    "password1234",
    "1234567890",
    "123456789",
    "qwerty12345",
    "qwertyuiop",
    "letmein123",
    "admin12345",
    "iloveyou12",
    "football12",
    "monkey1234",
    "dragon1234",
    "sunshine12",
    "princess12",
    "welcome123",
    "abc1234567",
    "1111111111",
    "1231231231",
    "pakistan123",
    "aegisnova1",
}


class _StrictModel(BaseModel):
    # Unknown fields are rejected instead of silently ignored, so client bugs
    # (and smuggled fields such as "role") surface as a clear 422.
    model_config = ConfigDict(extra="forbid")


class RegisterIn(_StrictModel):
    name: str = Field(min_length=2, max_length=80)
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        cleaned = " ".join(value.split())
        if len(cleaned) < 2:
            raise ValueError("Name is too short")
        return cleaned

    @field_validator("password")
    @classmethod
    def _reject_common_password(cls, value: str) -> str:
        if value.strip().lower() in _COMMON_PASSWORDS:
            raise ValueError("Password is too common; choose a longer, unique passphrase")
        return value


class LoginIn(_StrictModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    # TOTP code or single-use recovery code; required only when MFA is on.
    mfa_code: str | None = Field(default=None, max_length=32)


def _reject_common(value: str) -> str:
    if value.strip().lower() in _COMMON_PASSWORDS:
        raise ValueError("Password is too common; choose a longer, unique passphrase")
    return value


class RefreshIn(_StrictModel):
    refresh_token: str = Field(min_length=20, max_length=256)


class LogoutIn(_StrictModel):
    # Optional: with a refresh token, only that session is revoked; without
    # one, logout keeps its historical revoke-everything semantics.
    refresh_token: str | None = Field(default=None, max_length=256)


class PasswordResetRequestIn(_StrictModel):
    email: EmailStr


class PasswordResetConfirmIn(_StrictModel):
    token: str = Field(min_length=10, max_length=256)
    new_password: str = Field(min_length=10, max_length=128)

    @field_validator("new_password")
    @classmethod
    def _check(cls, value: str) -> str:
        return _reject_common(value)


class VerifyEmailIn(_StrictModel):
    token: str = Field(min_length=10, max_length=256)


class VerifyEmailRequestIn(_StrictModel):
    email: EmailStr


class MfaCodeIn(_StrictModel):
    code: str = Field(min_length=6, max_length=32)


class MfaDisableIn(_StrictModel):
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=32)


def _clean_text(value: str) -> str:
    """Strip surrounding whitespace; reject NUL/control characters (except
    newline/tab) that have no place in URLs, indicators or chat text."""
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", value):
        raise ValueError("Value contains control characters")
    return value.strip()


class URLIn(_StrictModel):
    url: str = Field(min_length=4, max_length=2048)

    @field_validator("url")
    @classmethod
    def _clean_url(cls, value: str) -> str:
        return _clean_text(value)


class EmailIn(_StrictModel):
    content: str = Field(min_length=10, max_length=20000)
    # Optional raw headers (e.g. pasted Authentication-Results / From /
    # Reply-To lines). Parsed only; DKIM is never cryptographically verified.
    headers: str = Field(default="", max_length=20000)


class NetworkIn(_StrictModel):
    scope: str = Field(min_length=3, max_length=100)


class AssistantTurn(_StrictModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=1000)

    @field_validator("content")
    @classmethod
    def _clean_content(cls, value: str) -> str:
        cleaned = _clean_text(value)
        if not cleaned:
            raise ValueError("Content must not be blank")
        return cleaned


class AssistantIn(_StrictModel):
    message: str = Field(min_length=1, max_length=1000)

    @field_validator("message")
    @classmethod
    def _clean_message(cls, value: str) -> str:
        cleaned = _clean_text(value)
        if not cleaned:
            raise ValueError("Message must not be blank")
        return cleaned
    # Prior conversation turns, oldest first. Capped so a client cannot
    # inflate the upstream AI request without bound.
    history: list[AssistantTurn] = Field(default_factory=list, max_length=20)


class ThreatIntelLookupIn(_StrictModel):
    kind: Literal["domain", "url", "hash"]
    value: str = Field(min_length=3, max_length=2048)

    @field_validator("value")
    @classmethod
    def _clean_value(cls, value: str) -> str:
        return _clean_text(value)


class LearningProgressIn(_StrictModel):
    lesson_slug: str = Field(min_length=1, max_length=80, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    completed: bool = False
    score: int | None = Field(default=None, ge=0, le=100)


class AdminUserPatch(_StrictModel):
    is_active: bool | None = None
    role: Literal["user", "analyst", "admin", "super_admin"] | None = None


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: str
    name: str
    role: str
    is_active: bool = True
    is_verified: bool = False
    mfa_enabled: bool = False
