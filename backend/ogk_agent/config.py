from __future__ import annotations

import os
import sys
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from ogk_shared.crypto_utils import (
    build_tls12_ssl_context,
    parse_cert_pins,
    resolve_runtime_key,
    verify_tls_endpoint_pin,
)
from ogk_shared.schemas import OfflineGraceMode


_BACKEND_ROOT = Path(__file__).resolve().parents[1]


def default_agent_data_dir() -> Path:
    if sys.platform == "win32":
        program_data = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        candidate = program_data / "OGK-Agent"
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            probe = candidate / ".write_probe"
            probe.touch()
            probe.unlink(missing_ok=True)
            return candidate
        except PermissionError:
            local_app_data = Path(
                os.environ.get(
                    "LOCALAPPDATA", str(Path.home() / "AppData" / "Local")
                )
            )
            fallback = local_app_data / "OGK-Agent"
            fallback.mkdir(parents=True, exist_ok=True)
            return fallback
    return Path.home() / ".local" / "share" / "ogk-agent"


def resolve_agent_env_files() -> tuple[str, ...]:
    """
    Returns ordered .env candidate files (lowest -> highest priority) so Windows
    SYSTEM services (whose default CWD is C:\\Windows\\System32) still load config.
    """
    candidates: list[Path] = [
        _BACKEND_ROOT / ".env",
        default_agent_data_dir() / ".env",
        Path.cwd() / ".env",
    ]
    override_raw = os.environ.get("OGK_ENV_FILE", "").strip()
    if override_raw:
        candidates.append(Path(override_raw).expanduser())

    seen: set[Path] = set()
    existing: list[str] = []
    for path in candidates:
        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        if resolved in seen:
            continue
        seen.add(resolved)
        if path.is_file():
            existing.append(str(resolved))

    return tuple(existing) if existing else (str(_BACKEND_ROOT / ".env"),)


class AgentSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(_BACKEND_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = Field(default="127.0.0.1", alias="OGK_AGENT_HOST")
    port: int = Field(default=17890, alias="OGK_AGENT_PORT")
    local_token: str = Field(default="", alias="OGK_LOCAL_TOKEN")
    server_url: str = Field(
        default="https://127.0.0.1:8443", alias="OGK_AGENT_SERVER_URL"
    )
    db_path: str = Field(default="", alias="OGK_AGENT_DB_PATH")

    heartbeat_interval_sec: int = Field(
        default=60, alias="OGK_HEARTBEAT_INTERVAL_SEC"
    )
    process_poll_interval_sec: int = Field(
        default=2, alias="OGK_PROCESS_POLL_INTERVAL_SEC"
    )

    offline_grace_days: int = Field(default=3, alias="OFFLINE_GRACE_DAYS")
    offline_grace_mode: OfflineGraceMode = Field(
        default=OfflineGraceMode.FAIL_OPEN,
        alias="OFFLINE_GRACE_MODE",
    )
    retention_days: int = Field(default=90, alias="OGK_RETENTION_DAYS")
    require_visible_indicator: bool = Field(
        default=True, alias="OGK_REQUIRE_VISIBLE_INDICATOR"
    )
    enforce_process_kill: bool = Field(
        default=True, alias="OGK_ENFORCE_PROCESS_KILL"
    )
    native_block_popup: bool = Field(
        default=True, alias="OGK_NATIVE_BLOCK_POPUP"
    )
    system_dns_enforce: bool = Field(
        default=True, alias="OGK_SYSTEM_DNS_ENFORCE"
    )
    block_doh_endpoints: bool = Field(
        default=True, alias="OGK_BLOCK_DOH_ENDPOINTS"
    )
    dns_enabled: bool = Field(default=True, alias="OGK_DNS_ENABLED")
    dns_host: str = Field(default="127.0.0.1", alias="OGK_DNS_HOST")
    dns_port: int = Field(default=53, alias="OGK_DNS_PORT")
    upstream_dns: str = Field(default="8.8.8.8", alias="OGK_UPSTREAM_DNS")
    upstream_dns_port: int = Field(default=53, alias="OGK_UPSTREAM_DNS_PORT")
    dns_block_mode: str = Field(default="nxdomain", alias="OGK_DNS_BLOCK_MODE")
    verify_ssl: bool = Field(default=True, alias="OGK_VERIFY_SSL")
    ca_cert_path: str = Field(default="", alias="OGK_CA_CERT_PATH")
    server_cert_sha256: str = Field(default="", alias="OGK_SERVER_CERT_SHA256")

    @property
    def resolved_host(self) -> str:
        # Security invariant: local UI HTTP server MUST bind strictly to loopback
        if self.host not in ("127.0.0.1", "localhost", "::1"):
            return "127.0.0.1"
        return self.host

    @property
    def resolved_dns_host(self) -> str:
        # Security invariant: local DNS proxy MUST bind strictly to 127.0.0.1 (never open resolver)
        if self.dns_host not in ("127.0.0.1", "localhost", "::1"):
            return "127.0.0.1"
        return "127.0.0.1" if self.dns_host == "localhost" else self.dns_host

    @property
    def resolved_db_path(self) -> Path:
        if self.db_path.strip():
            return Path(self.db_path).expanduser().resolve()
        return default_agent_data_dir() / "agent_cache.db"

    @property
    def parsed_cert_pins(self) -> list[str]:
        return parse_cert_pins(self.server_cert_sha256)

    def resolved_local_encryption_key(self) -> bytes:
        return resolve_runtime_key(
            env_var_name="OGK_AGENT_STORAGE_KEY",
            key_file=self.resolved_db_path.parent / ".ogk_agent_key",
            use_dpapi_for_keyfile=True,
        )

    def _resolved_ca_cert_path(self) -> str | None:
        if self.ca_cert_path.strip():
            return str(Path(self.ca_cert_path).expanduser().resolve())
        program_ca = default_agent_data_dir() / "server-ca.pem"
        if program_ca.is_file():
            return str(program_ca)
        from urllib.parse import urlparse

        parsed = urlparse(self.server_url)
        host = (parsed.hostname or "").strip().lower()
        if host in ("127.0.0.1", "localhost", "::1"):
            local_dev_cert = _BACKEND_ROOT / "certs" / "cert.pem"
            if local_dev_cert.is_file():
                return str(local_dev_cert)
        return None

    @property
    def httpx_verify(self):
        if not self.verify_ssl:
            return False
        return build_tls12_ssl_context(
            ca_cert_path=self._resolved_ca_cert_path(), verify_ssl=True
        )

    def build_ws_ssl_context(self):
        return build_tls12_ssl_context(
            ca_cert_path=self._resolved_ca_cert_path(),
            verify_ssl=bool(self.verify_ssl),
        )

    def verify_server_pin_if_configured(self) -> None:
        pins = self.parsed_cert_pins
        if not pins:
            return
        from urllib.parse import urlparse

        parsed = urlparse(self.server_url)
        if parsed.scheme.lower() not in ("https", "wss"):
            return
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 443
        verify_tls_endpoint_pin(
            host,
            port,
            pins,
            ca_cert_path=self._resolved_ca_cert_path(),
            verify_ssl=bool(self.verify_ssl),
        )


def get_agent_settings() -> AgentSettings:
    return AgentSettings(_env_file=resolve_agent_env_files())
