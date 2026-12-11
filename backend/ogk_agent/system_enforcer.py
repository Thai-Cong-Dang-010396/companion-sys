from __future__ import annotations

import base64
import ipaddress
import json
import logging
import os
import shutil
import subprocess
import sys
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger("ogk_agent.system_enforcer")

_LINUX_RESOLV_CONF = Path("/etc/resolv.conf")
_DNS_BACKUP_FILENAME = "system_dns_backup.json"
_LOOPBACK_DNS_ADDRS = frozenset({"127.0.0.1", "::1"})


@dataclass
class SystemEnforcementStatus:
    platform: str
    isElevated: bool
    systemDnsEnforced: bool
    dohBrowserPolicyEnforced: bool
    ipv6DnsHandled: bool = False
    ipv6DnsMode: str | None = None
    backupPresent: bool = False
    dnsServerConfigured: str | None = None
    adaptersUpdated: list[str] = field(default_factory=list)
    lastAppliedAt: str | None = None
    lastError: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_process_elevated() -> bool:
    if sys.platform == "win32":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return hasattr(os, "geteuid") and os.geteuid() == 0
    except Exception:
        return False


def _backup_path(data_dir: Path) -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir / _DNS_BACKUP_FILENAME


def sanitize_dns_servers(servers: list[Any] | tuple[Any, ...] | None) -> list[str]:
    """Filters to valid non-loopback IPv4/IPv6 DNS server addresses for safe backup/restore."""
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in servers or []:
        text = str(raw or "").strip()
        if not text:
            continue
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            continue
        norm = str(addr)
        if norm in _LOOPBACK_DNS_ADDRS or norm in seen:
            continue
        seen.add(norm)
        cleaned.append(norm)
    return cleaned


def build_windows_apply_dns_script(*, ipv6_proxy_listening: bool = False) -> str:
    """
    Builds the PowerShell script that backs up IPv4+IPv6 DNS and routes active adapters
    through the local proxy. Uses fast .NET NetworkInterface + netsh (validate=no) first
    to avoid slow WMI/CIM startup timeouts, falling back to NetTCPIP cmdlets when needed.
    """
    ipv6_fallback_action = (
        "Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ServerAddresses @('::1') -ErrorAction Stop"
        if ipv6_proxy_listening
        else "Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ServerAddresses @('::1') -ErrorAction SilentlyContinue"
    )
    ipv6_fast_fallback = (
        "Set-DnsClientServerAddress -InterfaceIndex $ifIdx -ServerAddresses @('::1') -ErrorAction Stop"
        if ipv6_proxy_listening
        else "Set-DnsClientServerAddress -InterfaceIndex $ifIdx -ServerAddresses @('::1') -ErrorAction SilentlyContinue"
    )
    return f"""
$ErrorActionPreference = 'Continue'
$netshExe = Join-Path $env:SystemRoot 'System32\\netsh.exe'
$backup = @()
$updated = @()

$nis = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {{
    $_.OperationalStatus -eq 'Up' -and
    $_.NetworkInterfaceType -ne 'Loopback' -and
    $_.NetworkInterfaceType -ne 'Tunnel' -and
    $_.Description -notmatch 'Loopback|Pseudo|Teredo|6to4|ISATAP'
}})

if ($nis.Count -gt 0) {{
    foreach ($ni in $nis) {{
        $ifIdx = 0
        $ipProps = $null
        try {{
            $ipProps = $ni.GetIPProperties()
            try {{
                $ifIdx = [int]$ipProps.GetIPv4Properties().Index
            }} catch {{
                try {{
                    $ifIdx = [int]$ipProps.GetIPv6Properties().Index
                }} catch {{
                    $ifIdx = 0
                }}
            }}
        }} catch {{
            continue
        }}
        if ($ifIdx -le 0) {{ continue }}

        $ipv4List = @()
        $ipv6List = @()
        if ($ipProps -and $ipProps.DnsAddresses) {{
            foreach ($addr in $ipProps.DnsAddresses) {{
                $ipStr = ($addr.IPAddressToString -split '%')[0]
                if ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {{
                    if ($ipStr -and $ipStr -ne '127.0.0.1') {{ $ipv4List += $ipStr }}
                }} elseif ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {{
                    if ($ipStr -and $ipStr -ne '::1') {{ $ipv6List += $ipStr }}
                }}
            }}
        }}

        $backup += @{{
            ifIndex = $ifIdx
            name = [string]$ni.Name
            servers = @($ipv4List)
            ipv4Servers = @($ipv4List)
            ipv6Servers = @($ipv6List)
        }}

        $v4Ok = $false
        if (Test-Path $netshExe) {{
            try {{
                & $netshExe interface ipv4 set dnsservers name="$($ni.Name)" source=static address=127.0.0.1 validate=no | Out-Null
                if ($LASTEXITCODE -eq 0) {{ $v4Ok = $true }}
            }} catch {{
                $v4Ok = $false
            }}
        }}
        if (-not $v4Ok) {{
            try {{
                Set-DnsClientServerAddress -InterfaceIndex $ifIdx -ServerAddresses @('127.0.0.1') -ErrorAction Stop
                $v4Ok = $true
            }} catch {{
                $v4Ok = $false
            }}
        }}

        $v6Ok = $false
        if (Test-Path $netshExe) {{
            try {{
                & $netshExe interface ipv6 set dnsservers name="$($ni.Name)" source=static address=::1 validate=no | Out-Null
                if ($LASTEXITCODE -eq 0) {{ $v6Ok = $true }}
            }} catch {{
                $v6Ok = $false
            }}
        }}
        if (-not $v6Ok) {{
            try {{
                {ipv6_fast_fallback}
            }} catch {{}}
        }}

        if ($v4Ok) {{
            $updated += [string]$ni.Name
        }}
    }}
}} else {{
    $adapters = @(Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback|Pseudo|Teredo|6to4|ISATAP' }})
    if ($adapters.Count -eq 0) {{
        $adapters = @(Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' -and $_.HardwareInterface -eq $true }})
    }}
    foreach ($ad in $adapters) {{
        $cfg4 = Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $cfg6 = Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue
        $ipv4List = @($cfg4.ServerAddresses) | Where-Object {{ $_ -and $_ -ne '127.0.0.1' }}
        $ipv6List = @($cfg6.ServerAddresses) | Where-Object {{ $_ -and $_ -ne '::1' }}
        $backup += @{{
            ifIndex = [int]$ad.ifIndex
            name = [string]$ad.Name
            servers = @($ipv4List)
            ipv4Servers = @($ipv4List)
            ipv6Servers = @($ipv6List)
        }}
        $v4Ok = $false
        try {{
            Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ServerAddresses @('127.0.0.1') -ErrorAction Stop
            $v4Ok = $true
        }} catch {{
            $v4Ok = $false
        }}
        try {{
            {ipv6_fallback_action}
        }} catch {{}}
        if ($v4Ok) {{
            $updated += [string]$ad.Name
        }}
    }}
}}

ipconfig /flushdns | Out-Null
@{{ backup = $backup; updated = $updated }} | ConvertTo-Json -Depth 5
""".strip()


def build_windows_restore_dns_commands(entries: list[dict[str, Any]]) -> list[str]:
    """Builds deterministic, validated PowerShell restore commands for backed-up adapters."""
    commands: list[str] = []
    for item in entries:
        try:
            if_idx = int(item.get("ifIndex") or 0)
        except (TypeError, ValueError):
            continue
        if if_idx <= 0:
            continue
        ipv4_orig = sanitize_dns_servers(item.get("ipv4Servers") or item.get("servers") or [])
        ipv6_orig = sanitize_dns_servers(item.get("ipv6Servers") or [])
        combined = sanitize_dns_servers([*ipv4_orig, *ipv6_orig])
        # Always reset first so any loopback IPv4/IPv6 ('127.0.0.1', '::1') is cleared back to DHCP/RA
        commands.append(
            f"Set-DnsClientServerAddress -InterfaceIndex {if_idx} -ResetServerAddresses"
        )
        if combined:
            addr_expr = ",".join(f"'{s}'" for s in combined)
            commands.append(
                f"Set-DnsClientServerAddress -InterfaceIndex {if_idx} -ServerAddresses @({addr_expr})"
            )
    return commands


def build_windows_disable_doh_script() -> str:
    return r"""
$ErrorActionPreference = 'SilentlyContinue'
$chromiumPaths = @(
    'HKLM:\SOFTWARE\Policies\Google\Chrome',
    'HKLM:\SOFTWARE\Policies\Microsoft\Edge',
    'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave-Browser',
    'HKLM:\SOFTWARE\Policies\Chromium',
    'HKLM:\SOFTWARE\Policies\CocCoc\Browser',
    'HKLM:\SOFTWARE\Policies\Opera Software',
    'HKLM:\SOFTWARE\Policies\Vivaldi'
)
foreach ($p in $chromiumPaths) {
    if (-not (Test-Path $p)) { New-Item -Path $p -Force | Out-Null }
    Set-ItemProperty -Path $p -Name 'DnsOverHttpsMode' -Value 'off' -Type String
    Set-ItemProperty -Path $p -Name 'BuiltInDnsClientEnabled' -Value 0 -Type DWord
    Set-ItemProperty -Path $p -Name 'QuicAllowed' -Value 0 -Type DWord
}
$dnscachePath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'
if (Test-Path $dnscachePath) {
    Set-ItemProperty -Path $dnscachePath -Name 'EnableAutoDoh' -Value 0 -Type DWord
}
$ff = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS'
if (-not (Test-Path $ff)) { New-Item -Path $ff -Force | Out-Null }
Set-ItemProperty -Path $ff -Name 'Enabled' -Value 0 -Type DWord
Set-ItemProperty -Path $ff -Name 'Locked' -Value 1 -Type DWord
""".strip()


def build_windows_clear_doh_script() -> str:
    return r"""
$ErrorActionPreference = 'SilentlyContinue'
$chromiumPaths = @(
    'HKLM:\SOFTWARE\Policies\Google\Chrome',
    'HKLM:\SOFTWARE\Policies\Microsoft\Edge',
    'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave-Browser',
    'HKLM:\SOFTWARE\Policies\Chromium',
    'HKLM:\SOFTWARE\Policies\CocCoc\Browser',
    'HKLM:\SOFTWARE\Policies\Opera Software',
    'HKLM:\SOFTWARE\Policies\Vivaldi'
)
foreach ($p in $chromiumPaths) {
    Remove-ItemProperty -Path $p -Name 'DnsOverHttpsMode'
    Remove-ItemProperty -Path $p -Name 'BuiltInDnsClientEnabled'
    Remove-ItemProperty -Path $p -Name 'QuicAllowed'
}
$dnscachePath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'
if (Test-Path $dnscachePath) {
    Remove-ItemProperty -Path $dnscachePath -Name 'EnableAutoDoh'
}
Remove-Item -Path 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS' -Recurse -Force
""".strip()


def _resolve_windows_powershell_exe() -> str:
    sys_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    candidate = Path(sys_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if candidate.is_file():
        return str(candidate)
    return shutil.which("powershell.exe") or shutil.which("powershell") or "powershell.exe"


def _resolve_windows_ipconfig_exe() -> str:
    sys_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    candidate = Path(sys_root) / "System32" / "ipconfig.exe"
    if candidate.is_file():
        return str(candidate)
    return shutil.which("ipconfig.exe") or shutil.which("ipconfig") or "ipconfig"


def _encode_powershell_command(script: str) -> str:
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


def _run_powershell(script: str, timeout: float = 45.0) -> tuple[int, str, str]:
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    ps_exe = _resolve_windows_powershell_exe()
    encoded = _encode_powershell_command(script)
    proc = subprocess.run(
        [
            ps_exe,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            encoded,
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=creation_flags,
    )
    return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()


def flush_os_dns_cache() -> bool:
    """Flushes the local OS DNS resolver cache after web filtering / lock changes."""
    try:
        if sys.platform == "win32":
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            proc = subprocess.run(
                [_resolve_windows_ipconfig_exe(), "/flushdns"],
                capture_output=True,
                text=True,
                timeout=5.0,
                creationflags=creation_flags,
            )
            return proc.returncode == 0
        if sys.platform.startswith("linux"):
            proc = subprocess.run(
                ["resolvectl", "flush-caches"],
                capture_output=True,
                text=True,
                timeout=3.0,
            )
            return proc.returncode == 0
    except Exception:
        return False
    return False


class SystemDnsAndDohEnforcer:
    """
    Applies and restores REAL OS-level DNS routing (127.0.0.1 + IPv6 loopback guard)
    and Browser DoH disablement on the child's computer so browsers and apps flow
    through OGK-Agent's local DNS proxy at 127.0.0.1:53.

    Safety invariants:
    - Always backs up prior IPv4 + IPv6 DNS settings before altering adapters and never overwrites
      an existing backup with loopback addresses.
    - Cleanly restores original DNS + removes browser DoH policies on stop or uninstall.
    """

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self._lock = threading.Lock()
        self._last_status = SystemEnforcementStatus(
            platform=sys.platform,
            isElevated=is_process_elevated(),
            systemDnsEnforced=False,
            dohBrowserPolicyEnforced=False,
            backupPresent=self.has_backup(),
        )

    def has_backup(self) -> bool:
        try:
            return (self.data_dir / _DNS_BACKUP_FILENAME).exists()
        except OSError:
            return False

    def get_status(self) -> dict[str, Any]:
        self._last_status.isElevated = is_process_elevated()
        self._last_status.backupPresent = self.has_backup()
        return self._last_status.to_dict()

    def apply(
        self,
        *,
        dns_port: int = 53,
        dns_proxy_running: bool = True,
        ipv6_proxy_listening: bool = False,
    ) -> dict[str, Any]:
        from datetime import datetime, timezone

        with self._lock:
            elevated = is_process_elevated()
            now_iso = datetime.now(timezone.utc).isoformat()
            status = SystemEnforcementStatus(
                platform=sys.platform,
                isElevated=elevated,
                systemDnsEnforced=False,
                dohBrowserPolicyEnforced=False,
                ipv6DnsHandled=False,
                backupPresent=self.has_backup(),
                lastAppliedAt=now_iso,
            )

            if not dns_proxy_running or int(dns_port) != 53:
                status.lastError = (
                    "DNS hệ thống Windows/Linux yêu cầu cổng chuẩn 53 trên 127.0.0.1 "
                    "(chạy OGK-Agent với quyền SYSTEM/Administrator để chiếm cổng 53 và chuyển DNS hệ điều hành)."
                )
                self._last_status = status
                return status.to_dict()

            if not elevated:
                status.lastError = (
                    "OGK-Agent chưa có quyền Administrator/SYSTEM nên chưa thể tự động đổi DNS card mạng "
                    "hoặc ghi policy tắt DoH của trình duyệt."
                )
                self._last_status = status
                return status.to_dict()

            if sys.platform == "win32":
                self._apply_windows(status, ipv6_proxy_listening=ipv6_proxy_listening)
            elif sys.platform.startswith("linux"):
                self._apply_linux(status)
            else:
                status.lastError = f"Chưa hỗ trợ tự động cấu hình DNS hệ thống trên nền tảng {sys.platform}."

            status.backupPresent = self.has_backup()
            self._last_status = status
            return status.to_dict()

    def restore(self) -> dict[str, Any]:
        with self._lock:
            elevated = is_process_elevated()
            if not elevated:
                self._last_status.isElevated = False
                self._last_status.backupPresent = self.has_backup()
                self._last_status.lastError = "Cần quyền Administrator/root để khôi phục DNS gốc."
                return self._last_status.to_dict()

            if sys.platform == "win32":
                self._restore_windows()
            elif sys.platform.startswith("linux"):
                self._restore_linux()

            self._last_status.isElevated = True
            self._last_status.systemDnsEnforced = False
            self._last_status.dohBrowserPolicyEnforced = False
            self._last_status.ipv6DnsHandled = False
            self._last_status.ipv6DnsMode = None
            self._last_status.dnsServerConfigured = None
            self._last_status.adaptersUpdated = []
            self._last_status.backupPresent = self.has_backup()
            self._last_status.lastError = None
            return self._last_status.to_dict()

    def _apply_windows(
        self,
        status: SystemEnforcementStatus,
        *,
        ipv6_proxy_listening: bool = False,
    ) -> None:
        backup_file = _backup_path(self.data_dir)
        ps_backup_and_set = build_windows_apply_dns_script(
            ipv6_proxy_listening=ipv6_proxy_listening
        )
        try:
            rc, out, err = _run_powershell(ps_backup_and_set)
            if rc != 0:
                status.lastError = err or "Không thể cập nhật DNS card mạng Windows."
                return
            data = json.loads(out or "{}")
            raw_backup = data.get("backup", [])
            if isinstance(raw_backup, dict):
                raw_backup = [raw_backup]
            if not backup_file.exists():
                sanitized_backup: list[dict[str, Any]] = []
                for entry in raw_backup or []:
                    if not isinstance(entry, dict):
                        continue
                    ipv4_list = sanitize_dns_servers(
                        entry.get("ipv4Servers") or entry.get("servers") or []
                    )
                    ipv6_list = sanitize_dns_servers(entry.get("ipv6Servers") or [])
                    sanitized_backup.append(
                        {
                            "ifIndex": int(entry.get("ifIndex") or 0),
                            "name": str(entry.get("name") or ""),
                            "servers": ipv4_list,
                            "ipv4Servers": ipv4_list,
                            "ipv6Servers": ipv6_list,
                        }
                    )
                backup_file.write_text(
                    json.dumps(sanitized_backup, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            raw_updated = data.get("updated") or []
            if isinstance(raw_updated, str):
                raw_updated = [raw_updated]
            updated_names = [str(n) for n in raw_updated if str(n).strip()]
            status.adaptersUpdated = updated_names
            status.systemDnsEnforced = len(updated_names) > 0
            status.ipv6DnsHandled = len(updated_names) > 0
            status.ipv6DnsMode = "loopback_ipv6" if ipv6_proxy_listening else "loopback_guard"
            status.dnsServerConfigured = (
                "127.0.0.1, ::1" if ipv6_proxy_listening else "127.0.0.1"
            )
            status.backupPresent = backup_file.exists()
        except Exception as exc:
            status.lastError = f"Lỗi cấu hình DNS Windows: {exc}"

        # Disable browser DoH bypass on Chrome, Edge, Brave, Chromium, CocCoc, Opera, Vivaldi & Firefox via HKLM Policies
        try:
            rc_doh, _, err_doh = _run_powershell(build_windows_disable_doh_script())
            if rc_doh == 0:
                status.dohBrowserPolicyEnforced = True
            elif not status.lastError:
                status.lastError = err_doh or None
        except Exception as exc:
            if not status.lastError:
                status.lastError = (
                    f"Chưa ghi được policy tắt DoH trình duyệt: {exc}"
                )

    def _restore_windows(self) -> None:
        backup_file = _backup_path(self.data_dir)
        try:
            if backup_file.exists():
                entries = json.loads(backup_file.read_text(encoding="utf-8"))
                if isinstance(entries, dict):
                    entries = [entries]
                cmds = build_windows_restore_dns_commands(entries or [])
                if cmds:
                    _run_powershell("\n".join(cmds))
                backup_file.unlink(missing_ok=True)
            else:
                _run_powershell(
                    "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback|Pseudo' } | "
                    "ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }"
                )
            _run_powershell("ipconfig /flushdns | Out-Null")
        except Exception as exc:
            logger.warning("Failed to restore Windows DNS: %s", exc)

        try:
            _run_powershell(build_windows_clear_doh_script())
        except Exception:
            pass

    def _apply_linux(self, status: SystemEnforcementStatus) -> None:
        backup_file = _backup_path(self.data_dir)
        try:
            if _LINUX_RESOLV_CONF.exists() and not backup_file.exists():
                existing_conf = _LINUX_RESOLV_CONF.read_text(
                    encoding="utf-8", errors="ignore"
                )
                if "Managed by OGK-Agent local DNS proxy" not in existing_conf:
                    backup_file.write_text(
                        json.dumps({"resolv_conf": existing_conf}, ensure_ascii=False),
                        encoding="utf-8",
                    )
            _LINUX_RESOLV_CONF.write_text(
                "# Managed by OGK-Agent local DNS proxy\nnameserver 127.0.0.1\noptions edns0\n",
                encoding="utf-8",
            )
            subprocess.run(["resolvectl", "flush-caches"], capture_output=True, timeout=3.0)
            status.systemDnsEnforced = True
            status.ipv6DnsHandled = True
            status.ipv6DnsMode = "loopback_guard"
            status.dnsServerConfigured = "127.0.0.1"
            status.adaptersUpdated = ["resolv.conf"]
            status.backupPresent = backup_file.exists()
        except Exception as exc:
            status.lastError = f"Không thể cập nhật /etc/resolv.conf: {exc}"

        try:
            for policy_dir in (
                Path("/etc/opt/chrome/policies/managed"),
                Path("/etc/chromium/policies/managed"),
            ):
                policy_dir.mkdir(parents=True, exist_ok=True)
                (policy_dir / "ogk_doh_off.json").write_text(
                    json.dumps(
                        {"DnsOverHttpsMode": "off", "BuiltInDnsClientEnabled": False}
                    ),
                    encoding="utf-8",
                )
            ff_dir = Path("/etc/firefox/policies")
            ff_dir.mkdir(parents=True, exist_ok=True)
            (ff_dir / "policies.json").write_text(
                json.dumps({"policies": {"DNSOverHTTPS": {"Enabled": False, "Locked": True}}}),
                encoding="utf-8",
            )
            status.dohBrowserPolicyEnforced = True
        except Exception as exc:
            logger.debug("Linux browser DoH policy write skipped: %s", exc)

    def _restore_linux(self) -> None:
        backup_file = _backup_path(self.data_dir)
        try:
            if backup_file.exists():
                payload = json.loads(backup_file.read_text(encoding="utf-8"))
                original = payload.get("resolv_conf")
                if isinstance(original, str) and original.strip():
                    _LINUX_RESOLV_CONF.write_text(original, encoding="utf-8")
                backup_file.unlink(missing_ok=True)
            for p in (
                Path("/etc/opt/chrome/policies/managed/ogk_doh_off.json"),
                Path("/etc/chromium/policies/managed/ogk_doh_off.json"),
                Path("/etc/firefox/policies/policies.json"),
            ):
                if p.exists():
                    p.unlink(missing_ok=True)
            subprocess.run(["resolvectl", "flush-caches"], capture_output=True, timeout=3.0)
        except Exception as exc:
            logger.warning("Failed to restore Linux DNS/DoH settings: %s", exc)

