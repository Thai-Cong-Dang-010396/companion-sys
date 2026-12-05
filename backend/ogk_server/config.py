from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from ogk_shared.crypto_utils import resolve_runtime_key
from ogk_shared.schemas import OfflineGraceMode


class ServerSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: str = Field(default="development", alias="OGK_ENV")
    host: str = Field(default="0.0.0.0", alias="OGK_SERVER_HOST")
    port: int = Field(default=8443, alias="OGK_SERVER_PORT")
    db_url: str = Field(
        default="sqlite:///./data/ogk_server.db",
        alias="OGK_SERVER_DB_URL",
    )

    jwt_secret: str = Field(
        default="",
        alias="OGK_JWT_SECRET",
    )
    jwt_algorithm: str = "HS256"
    # Session & token lifetimes per Security Matrix:
    # - Parent/Admin/Child-view sessions: 12 hours (720 minutes)
    # - Device access tokens: 15 minutes + refresh token rotation
    parent_session_minutes: int = Field(
        default=720, alias="OGK_PARENT_SESSION_MINUTES"
    )
    device_access_token_minutes: int = Field(
        default=15, alias="OGK_DEVICE_ACCESS_TOKEN_MINUTES"
    )
    access_token_minutes: int = Field(default=30, alias="OGK_ACCESS_TOKEN_MINUTES")
    refresh_token_days: int = Field(default=30, alias="OGK_REFRESH_TOKEN_DAYS")
    enrollment_ttl_minutes: int = Field(
        default=10, alias="OGK_ENROLLMENT_TTL_MINUTES"
    )

    cookie_secure: bool = Field(default=True, alias="OGK_COOKIE_SECURE")
    cookie_samesite: str = Field(default="lax", alias="OGK_COOKIE_SAMESITE")
    retention_days: int = Field(default=90, alias="OGK_RETENTION_DAYS")

    field_encryption_key: str = Field(
        default="", alias="OGK_FIELD_ENCRYPTION_KEY"
    )
    policy_signing_secret: str = Field(
        default="", alias="OGK_POLICY_SIGNING_SECRET"
    )

    cors_origins_raw: str = Field(
        default="http://localhost:3000,http://127.0.0.1:3000",
        alias="OGK_CORS_ORIGINS",
    )

    default_parent_username: str = Field(
        default="phuhuynh@ogk.local",
        alias="OGK_DEFAULT_PARENT_USERNAME",
    )
    default_parent_password: str = Field(
        default="ogk-demo-parent-change-me",
        alias="OGK_DEFAULT_PARENT_PASSWORD",
    )
    default_admin_username: str = Field(
        default="",
        alias="OGK_DEFAULT_ADMIN_USERNAME",
    )
    default_admin_password: str = Field(
        default="",
        alias="OGK_DEFAULT_ADMIN_PASSWORD",
    )
    default_child_view_username: str = Field(
        default="",
        alias="OGK_DEFAULT_CHILD_VIEW_USERNAME",
    )
    default_child_view_password: str = Field(
        default="",
        alias="OGK_DEFAULT_CHILD_VIEW_PASSWORD",
    )
    password_min_length: int = Field(default=10, alias="OGK_PASSWORD_MIN_LENGTH")
    auth_max_failed_attempts: int = Field(
        default=5, alias="OGK_AUTH_MAX_FAILED_ATTEMPTS"
    )
    auth_lockout_minutes: int = Field(
        default=15, alias="OGK_AUTH_LOCKOUT_MINUTES"
    )
    auth_rate_limit_max_requests: int = Field(
        default=15, alias="OGK_AUTH_RATE_LIMIT_MAX_REQUESTS"
    )
    auth_rate_limit_window_seconds: int = Field(
        default=60, alias="OGK_AUTH_RATE_LIMIT_WINDOW_SECONDS"
    )
    trust_proxy_headers: bool = Field(
        default=False, alias="OGK_TRUST_PROXY_HEADERS"
    )

    offline_grace_days: int = Field(default=3, alias="OFFLINE_GRACE_DAYS")
    offline_grace_mode: OfflineGraceMode = Field(
        default=OfflineGraceMode.FAIL_OPEN,
        alias="OFFLINE_GRACE_MODE",
    )

    @property
    def cors_origins(self) -> list[str]:
        return [
            origin.strip()
            for origin in self.cors_origins_raw.split(",")
            if origin.strip()
        ]

    @property
    def data_dir(self) -> Path:
        if self.db_url.startswith("sqlite:///"):
            raw = self.db_url.removeprefix("sqlite:///")
            if raw and raw != ":memory:":
                return Path(raw).expanduser().resolve().parent
        return Path("./data").resolve()

    def resolved_jwt_secret(self) -> str:
        if self.jwt_secret.strip():
            return self.jwt_secret.strip()
        key_bytes = resolve_runtime_key(
            env_var_name="OGK_JWT_SECRET",
            key_file=self.data_dir / ".ogk_jwt_key",
        )
        return key_bytes.hex()

    def resolved_field_encryption_key(self) -> bytes:
        return resolve_runtime_key(
            env_var_name="OGK_FIELD_ENCRYPTION_KEY",
            explicit_value=self.field_encryption_key,
            key_file=self.data_dir / ".ogk_field_key",
            use_dpapi_for_keyfile=True,
        )

    def resolved_policy_signing_secret(self) -> bytes:
        return resolve_runtime_key(
            env_var_name="OGK_POLICY_SIGNING_SECRET",
            explicit_value=self.policy_signing_secret,
            key_file=self.data_dir / ".ogk_policy_hmac_key",
            use_dpapi_for_keyfile=True,
        )


def get_server_settings() -> ServerSettings:
    return ServerSettings()
