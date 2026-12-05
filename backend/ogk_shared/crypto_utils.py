from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import socket
import ssl
import sys
from pathlib import Path
from typing import Any

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    _HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - optional only in minimal stdlib test sandboxes
    x509 = None  # type: ignore[assignment]
    hashes = None  # type: ignore[assignment]
    serialization = None  # type: ignore[assignment]
    AESGCM = None  # type: ignore[assignment]
    _HAS_CRYPTOGRAPHY = False


DPAPI_PREFIX = "dpapi-v1:"
AES_GCM_PREFIX = "aes-gcm-v1:"
HASH_PREFIX = "sha256:"
HMAC_EXCLUDED_FIELDS = frozenset({"policySignature", "signatureAlg", "signedAt"})

_EPHEMERAL_KEYS: dict[str, bytes] = {}


def has_cryptography() -> bool:
    return _HAS_CRYPTOGRAPHY


def is_encrypted_value(value: str | None) -> bool:
    if not value:
        return False
    return value.startswith(AES_GCM_PREFIX) or value.startswith(DPAPI_PREFIX)


def hash_device_secret(raw_secret: str) -> str:
    """Deterministic SHA-256 hex digest for hashing device secrets/fingerprints at rest."""
    return hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()


def _decode_32_byte_key(raw_value: str) -> bytes:
    cleaned = raw_value.strip()
    if len(cleaned) == 64:
        try:
            raw = bytes.fromhex(cleaned)
            if len(raw) == 32:
                return raw
        except ValueError:
            pass
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            padded = cleaned + ("=" * ((-len(cleaned)) % 4))
            decoded = decoder(padded.encode("ascii"))
            if len(decoded) == 32:
                return decoded
        except (ValueError, binascii.Error, UnicodeEncodeError):
            pass
    return hashlib.sha256(cleaned.encode("utf-8")).digest()


def resolve_runtime_key(
    *,
    env_var_name: str,
    explicit_value: str | None = None,
    key_file: Path | None = None,
    use_dpapi_for_keyfile: bool = False,
) -> bytes:
    """
    Resolves a 32-byte symmetric key strictly from environment variable, DPAPI/0600 local keyfile,
    or process-scoped CSPRNG ephemeral key (never a hardcoded key literal).
    """
    candidate = (explicit_value or os.environ.get(env_var_name, "")).strip()
    if candidate:
        return _decode_32_byte_key(candidate)

    cache_key = f"{env_var_name}:{key_file or 'mem'}"
    if cache_key in _EPHEMERAL_KEYS:
        return _EPHEMERAL_KEYS[cache_key]

    if key_file is not None:
        try:
            if key_file.exists():
                stored = key_file.read_text(encoding="utf-8").strip()
                if stored.startswith(DPAPI_PREFIX) and sys.platform == "win32":
                    raw_blob = base64.b64decode(stored[len(DPAPI_PREFIX) :])
                    unprotected = dpapi_unprotect(raw_blob)
                    if len(unprotected) == 32:
                        _EPHEMERAL_KEYS[cache_key] = unprotected
                        return unprotected
                elif stored:
                    parsed = _decode_32_byte_key(stored)
                    _EPHEMERAL_KEYS[cache_key] = parsed
                    return parsed
        except Exception:
            pass

    generated = secrets.token_bytes(32)
    if key_file is not None:
        try:
            key_file.parent.mkdir(parents=True, exist_ok=True)
            if use_dpapi_for_keyfile and sys.platform == "win32":
                blob = dpapi_protect(generated)
                key_file.write_text(
                    DPAPI_PREFIX + base64.b64encode(blob).decode("ascii"),
                    encoding="utf-8",
                )
            else:
                key_file.write_text(
                    base64.urlsafe_b64encode(generated).decode("ascii"),
                    encoding="utf-8",
                )
            if os.name == "posix":
                os.chmod(key_file, 0o600)
        except Exception:
            pass

    _EPHEMERAL_KEYS[cache_key] = generated
    return generated


def dpapi_protect(plaintext: bytes, *, entropy: bytes | None = None) -> bytes:
    """Protects bytes with Windows DPAPI (CryptProtectData)."""
    if sys.platform != "win32":
        raise RuntimeError("Windows DPAPI is only available on win32 platforms.")

    class _DataBlob(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]

    in_buf = (ctypes.c_ubyte * len(plaintext))(*plaintext) if plaintext else None
    in_blob = _DataBlob(len(plaintext), in_buf)  # type: ignore[arg-type]
    out_blob = _DataBlob()

    ent_blob = None
    if entropy:
        ent_buf = (ctypes.c_ubyte * len(entropy))(*entropy)
        ent_blob = ctypes.byref(_DataBlob(len(entropy), ent_buf))  # type: ignore[arg-type]

    # CRYPTPROTECT_LOCAL_MACHINE (0x04) allows SYSTEM service + Admins on machine
    flags = 0x01 | 0x04
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        None,
        ent_blob,
        None,
        None,
        flags,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError("CryptProtectData failed")
    try:
        return bytes(ctypes.string_at(out_blob.pbData, out_blob.cbData))
    finally:
        kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(ciphertext: bytes, *, entropy: bytes | None = None) -> bytes:
    """Unprotects bytes previously sealed with Windows DPAPI (CryptUnprotectData)."""
    if sys.platform != "win32":
        raise RuntimeError("Windows DPAPI is only available on win32 platforms.")

    class _DataBlob(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]

    in_buf = (ctypes.c_ubyte * len(ciphertext))(*ciphertext)
    in_blob = _DataBlob(len(ciphertext), in_buf)  # type: ignore[arg-type]
    out_blob = _DataBlob()

    ent_blob = None
    if entropy:
        ent_buf = (ctypes.c_ubyte * len(entropy))(*entropy)
        ent_blob = ctypes.byref(_DataBlob(len(entropy), ent_buf))  # type: ignore[arg-type]

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ent_blob,
        None,
        None,
        0x01,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError("CryptUnprotectData failed")
    try:
        return bytes(ctypes.string_at(out_blob.pbData, out_blob.cbData))
    finally:
        kernel32.LocalFree(out_blob.pbData)


def encrypt_sensitive_field(
    plaintext: str | None,
    key: bytes,
    *,
    prefer_dpapi: bool = False,
    aad: bytes | None = None,
) -> str | None:
    """Encrypts a sensitive database/cache field using DPAPI (Windows if requested) or AES-256-GCM."""
    if plaintext is None or plaintext == "":
        return plaintext
    if is_encrypted_value(plaintext):
        return plaintext

    raw_bytes = plaintext.encode("utf-8")
    if prefer_dpapi and sys.platform == "win32":
        try:
            protected = dpapi_protect(raw_bytes)
            return DPAPI_PREFIX + base64.b64encode(protected).decode("ascii")
        except Exception:
            pass

    if not _HAS_CRYPTOGRAPHY or AESGCM is None:
        raise RuntimeError(
            "cryptography library is required for AES-256-GCM field encryption."
        )

    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, raw_bytes, aad)
    return (
        f"{AES_GCM_PREFIX}"
        f"{base64.b64encode(nonce).decode('ascii')}:"
        f"{base64.b64encode(ct).decode('ascii')}"
    )


def decrypt_sensitive_field(
    stored: str | None,
    key: bytes,
    *,
    aad: bytes | None = None,
) -> str | None:
    """Decrypts DPAPI or AES-256-GCM encrypted fields; cleanly supports legacy plaintext values during migration."""
    if stored is None or stored == "":
        return stored

    if stored.startswith(DPAPI_PREFIX):
        blob = base64.b64decode(stored[len(DPAPI_PREFIX) :].encode("ascii"))
        return dpapi_unprotect(blob).decode("utf-8")

    if stored.startswith(AES_GCM_PREFIX):
        if not _HAS_CRYPTOGRAPHY or AESGCM is None:
            raise RuntimeError(
                "cryptography library is required to decrypt AES-256-GCM fields."
            )
        rest = stored[len(AES_GCM_PREFIX) :]
        nonce_b64, ct_b64 = rest.split(":", 1)
        nonce = base64.b64decode(nonce_b64.encode("ascii"))
        ct = base64.b64decode(ct_b64.encode("ascii"))
        return AESGCM(key).decrypt(nonce, ct, aad).decode("utf-8")

    return stored


def canonical_policy_bytes(payload: dict[str, Any]) -> bytes:
    filtered = {k: v for k, v in payload.items() if k not in HMAC_EXCLUDED_FIELDS}
    canonical = json.dumps(
        filtered,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return canonical.encode("utf-8")


def sign_policy_payload(payload: dict[str, Any], secret: bytes | str) -> str:
    key_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    digest = hmac.new(key_bytes, canonical_policy_bytes(payload), hashlib.sha256).hexdigest()
    return digest


def verify_policy_payload(
    payload: dict[str, Any],
    signature: str | None,
    secret: bytes | str,
) -> bool:
    if not signature or not isinstance(signature, str):
        return False
    expected = sign_policy_payload(payload, secret)
    return hmac.compare_digest(expected.lower(), signature.strip().lower())


def normalize_cert_pin(pin: str) -> str:
    """Normalizes a cert/SPKI SHA-256 pin (hex, colon-hex, or sha256/<b64>) to 64-char lowercase hex."""
    cleaned = pin.strip()
    if cleaned.lower().startswith("sha256/"):
        cleaned = cleaned[7:]
    elif cleaned.lower().startswith("sha256:"):
        cleaned = cleaned[7:]
    hex_candidate = cleaned.replace(":", "").replace(" ", "").lower()
    if len(hex_candidate) == 64:
        try:
            bytes.fromhex(hex_candidate)
            return hex_candidate
        except ValueError:
            pass
    try:
        raw = base64.b64decode(cleaned.encode("ascii"))
        if len(raw) == 32:
            return raw.hex().lower()
    except Exception:
        pass
    raise ValueError(f"Invalid SHA-256 certificate pin format: {pin!r}")


def parse_cert_pins(raw_pins: str | None) -> set[str]:
    if not raw_pins:
        return set()
    pins: set[str] = set()
    for part in raw_pins.split(","):
        p = part.strip()
        if p:
            pins.add(normalize_cert_pin(p))
    return pins


def compute_der_cert_sha256(cert_der: bytes) -> str:
    return hashlib.sha256(cert_der).hexdigest().lower()


def compute_spki_sha256(cert_der: bytes) -> str | None:
    if not _HAS_CRYPTOGRAPHY or x509 is None or serialization is None:
        return None
    try:
        cert = x509.load_der_x509_certificate(cert_der)
        spki_der = cert.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return hashlib.sha256(spki_der).hexdigest().lower()
    except Exception:
        return None


def verify_cert_pin(cert_der: bytes, expected_pins: set[str]) -> bool:
    if not expected_pins:
        return True
    cert_fp = compute_der_cert_sha256(cert_der)
    spki_fp = compute_spki_sha256(cert_der)
    for pin in expected_pins:
        if hmac.compare_digest(cert_fp, pin):
            return True
        if spki_fp and hmac.compare_digest(spki_fp, pin):
            return True
    return False


def build_tls12_ssl_context(
    *,
    verify_ssl: bool = True,
    ca_cert_path: str | None = None,
) -> ssl.SSLContext:
    """Constructs a TLS client SSLContext enforcing TLS 1.2+ floor."""
    if not verify_ssl:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif ca_cert_path and ca_cert_path.strip():
        ctx = ssl.create_default_context(
            cafile=str(Path(ca_cert_path).expanduser().resolve())
        )
    else:
        ctx = ssl.create_default_context()

    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class CertificatePinningError(ssl.SSLError):
    """Raised when server leaf certificate / SPKI does not match OGK_SERVER_CERT_SHA256."""


def verify_tls_endpoint_pin(
    host: str,
    port: int,
    expected_pins: set[str],
    *,
    verify_ssl: bool = True,
    ca_cert_path: str | None = None,
    timeout: float = 5.0,
) -> tuple[bool, str]:
    """Performs an explicit TLS 1.2+ handshake and verifies server cert against expected SHA-256 pins."""
    if not expected_pins:
        return True, "no_pin_configured"
    ctx = build_tls12_ssl_context(verify_ssl=verify_ssl, ca_cert_path=ca_cert_path)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der_bytes = ssock.getpeercert(binary_form=True)
            if not der_bytes:
                raise CertificatePinningError("Peer did not present an X.509 certificate.")
            if not verify_cert_pin(der_bytes, expected_pins):
                actual = compute_der_cert_sha256(der_bytes)
                raise CertificatePinningError(
                    f"TLS certificate pin mismatch for {host}:{port} (got sha256:{actual[:16]}...)."
                )
            return True, compute_der_cert_sha256(der_bytes)
