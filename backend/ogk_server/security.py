from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import jwt
from fastapi import HTTPException, status

from ogk_server.config import ServerSettings
from ogk_shared.crypto_utils import (
    decrypt_sensitive_field,
    encrypt_sensitive_field,
    hash_device_secret,
)
from ogk_shared.schemas import utc_now

try:
    from passlib.context import CryptContext

    _HAS_PASSLIB = True
except ImportError:
    CryptContext = None  # type: ignore[assignment]
    _HAS_PASSLIB = False

try:
    import pyotp

    _HAS_PYOTP = True
except ImportError:
    pyotp = None  # type: ignore[assignment]
    _HAS_PYOTP = False


def _build_pwd_context() -> Any:
    if not _HAS_PASSLIB or CryptContext is None:
        return None
    try:
        import argon2  # noqa: F401

        return CryptContext(
            schemes=["argon2", "scrypt"],
            default="argon2",
            deprecated="auto",
            argon2__type="ID",
        )
    except Exception:
        return CryptContext(
            schemes=["scrypt"],
            default="scrypt",
            deprecated="auto",
        )


_PWD_CONTEXT = _build_pwd_context()


def validate_password_policy(password: str, min_length: int = 10) -> None:
    if len(password) < min_length:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Mật khẩu phụ huynh phải có tối thiểu {min_length} ký tự.",
        )


def hash_password(password: str) -> str:
    if _PWD_CONTEXT is not None:
        return str(_PWD_CONTEXT.hash(password))

    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    return f"scrypt${base64.b64encode(salt).decode('ascii')}${base64.b64encode(digest).decode('ascii')}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not password or not stored_hash:
        return False

    try:
        if stored_hash.startswith("pbkdf2_sha256$"):
            _, salt, expected = stored_hash.split("$", 2)
            actual = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000
            ).hex()
            return hmac.compare_digest(actual, expected)

        if stored_hash.startswith("scrypt$"):
            _, salt_b64, expected_b64 = stored_hash.split("$", 2)
            salt = base64.b64decode(salt_b64.encode("ascii"))
            expected = base64.b64decode(expected_b64.encode("ascii"))
            actual = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=16384,
                r=8,
                p=1,
                dklen=len(expected),
            )
            return hmac.compare_digest(actual, expected)

        if _PWD_CONTEXT is not None:
            return bool(_PWD_CONTEXT.verify(password, stored_hash))
    except Exception:
        return False

    return False


def needs_password_rehash(stored_hash: str) -> bool:
    if _PWD_CONTEXT is None:
        return stored_hash.startswith("pbkdf2_sha256$")
    if stored_hash.startswith(("pbkdf2_sha256$", "scrypt$")):
        return True
    try:
        return bool(_PWD_CONTEXT.needs_update(stored_hash))
    except Exception:
        return False


_DUMMY_PASSWORD_HASH: str | None = None


def verify_dummy_password(password: str) -> None:
    """Runs constant-cost hash check when user account does not exist to prevent timing side-channels."""
    global _DUMMY_PASSWORD_HASH
    if _DUMMY_PASSWORD_HASH is None:
        _DUMMY_PASSWORD_HASH = hash_password("ogk-timing-defense-placeholder")
    verify_password(password, _DUMMY_PASSWORD_HASH)


# === TOTP Two-Factor Authentication (RFC 6238) ===


def generate_totp_secret() -> str:
    if _HAS_PYOTP and pyotp is not None:
        return str(pyotp.random_base32())
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_totp_uri(
    secret: str,
    username: str,
    issuer: str = "OGK Nguoi Ban Dong Hanh",
) -> str:
    if _HAS_PYOTP and pyotp is not None:
        return str(pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer))
    label = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&digits=6&period=30"


def _compute_hotp(secret: str, counter: int, digits: int = 6) -> str:
    normalized = secret.strip().upper().replace(" ", "")
    padding = (-len(normalized)) % 8
    key = base64.b32decode(normalized + ("=" * padding), casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (
        10**digits
    )
    return str(code_int).zfill(digits)


def verify_totp(secret: str, code: str, *, valid_window: int = 1) -> bool:
    if not secret or not code:
        return False
    cleaned = code.strip().replace(" ", "").replace("-", "")
    if len(cleaned) != 6 or not cleaned.isdigit():
        return False

    if _HAS_PYOTP and pyotp is not None:
        try:
            return bool(pyotp.TOTP(secret).verify(cleaned, valid_window=valid_window))
        except Exception:
            return False

    try:
        current_counter = int(time.time() // 30)
        for delta in range(-valid_window, valid_window + 1):
            candidate = _compute_hotp(secret, current_counter + delta)
            if hmac.compare_digest(candidate, cleaned):
                return True
    except Exception:
        return False
    return False


def hash_opaque_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def encrypt_server_field(plaintext: str | None, settings: ServerSettings) -> str | None:
    if plaintext is None or plaintext == "":
        return plaintext
    return encrypt_sensitive_field(
        plaintext, settings.resolved_field_encryption_key(), prefer_dpapi=True
    )


def decrypt_server_field(stored: str | None, settings: ServerSettings) -> str | None:
    if stored is None or stored == "":
        return stored
    return decrypt_sensitive_field(stored, settings.resolved_field_encryption_key())


def derive_device_hmac_key(device_id: str, settings: ServerSettings) -> str:
    master = settings.resolved_policy_signing_secret()
    return hmac.new(
        master,
        f"ogk-policy-hmac:{device_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def generate_enrollment_code(length: int = 8) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def create_access_token(
    *,
    subject: str,
    role: str,
    settings: ServerSettings,
    extra: dict[str, Any] | None = None,
    expires_minutes: int | None = None,
    jti: str | None = None,
) -> tuple[str, int]:
    now = utc_now()
    if expires_minutes is not None:
        ttl_minutes = expires_minutes
    elif role == "agent":
        ttl_minutes = settings.device_access_token_minutes
    elif role in ("parent", "child-view", "admin"):
        ttl_minutes = settings.parent_session_minutes
    else:
        ttl_minutes = settings.access_token_minutes
    exp = now + timedelta(minutes=ttl_minutes)
    payload: dict[str, Any] = {
        "sub": subject,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        **(extra or {}),
    }
    if jti:
        payload["jti"] = jti
    encoded = jwt.encode(
        payload, settings.resolved_jwt_secret(), algorithm=settings.jwt_algorithm
    )
    return encoded, ttl_minutes * 60


def decode_access_token(token: str, settings: ServerSettings) -> dict[str, Any]:
    try:
        payload = jwt.decode(
            token,
            settings.resolved_jwt_secret(),
            algorithms=[settings.jwt_algorithm],
        )
        return dict(payload)
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token đã hết hạn.",
        ) from exc
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token không hợp lệ.",
        ) from exc


def extract_bearer_token(authorization: str | None) -> str:
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thiếu header Authorization: Bearer <token>.",
        )
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Định dạng Authorization phải là Bearer <token>.",
        )
    return parts[1].strip()


def ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


__all__ = [
    "build_totp_uri",
    "create_access_token",
    "decode_access_token",
    "decrypt_server_field",
    "derive_device_hmac_key",
    "encrypt_server_field",
    "ensure_utc",
    "extract_bearer_token",
    "generate_enrollment_code",
    "generate_totp_secret",
    "hash_device_secret",
    "hash_opaque_token",
    "hash_password",
    "needs_password_rehash",
    "validate_password_policy",
    "verify_dummy_password",
    "verify_password",
    "verify_totp",
]
