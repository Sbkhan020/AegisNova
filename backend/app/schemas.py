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


class URLIn(_StrictModel):
    url: str = Field(min_length=4, max_length=2048)


class EmailIn(_StrictModel):
    content: str = Field(min_length=10, max_length=20000)
    # Optional raw headers (e.g. pasted Authentication-Results / From /
    # Reply-To lines). Parsed only; DKIM is never cryptographically verified.
    headers: str = Field(default="", max_length=20000)


class NetworkIn(_StrictModel):
    scope: str = Field(min_length=3, max_length=100)


class AssistantIn(_StrictModel):
    message: str = Field(min_length=1, max_length=1000)


class AdminUserPatch(_StrictModel):
    is_active: bool | None = None
    role: Literal["user", "admin"] | None = None


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: str
    name: str
    role: str
    is_active: bool = True
