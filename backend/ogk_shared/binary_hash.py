from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Any

from ogk_shared.safety_policy import (
    PROTECTED_OS_AND_EMERGENCY_EXECUTABLES,
    is_protected_app_rule,
    is_protected_executable,
)

# Protected OS/system/emergency/host binaries that OGK-Agent MUST never terminate
PROTECTED_SYSTEM_EXECUTABLES: frozenset[str] = frozenset(
    {
        "system",
        "idle",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "explorer.exe",
        "winlogon.exe",
        "dwm.exe",
        "taskmgr.exe",
        "ogk_agent.exe",
        "ogk-agent.exe",
        "phoneexperiencehost.exe",
        "emergencydialer.exe",
    }
)

# Additional OS session/shell & agent runtime binaries exempt during strict device lockdown
LOCK_EXEMPT_SYSTEM_EXECUTABLES: frozenset[str] = (
    PROTECTED_SYSTEM_EXECUTABLES
    | PROTECTED_OS_AND_EMERGENCY_EXECUTABLES
    | frozenset(
        {
            "python",
            "python.exe",
            "python3",
            "python3.exe",
            "pythonw.exe",
            "uvicorn",
            "uvicorn.exe",
            "conhost.exe",
            "fontdrvhost.exe",
            "ctfmon.exe",
            "audiodg.exe",
            "spoolsv.exe",
            "dllhost.exe",
            "wudfhost.exe",
            "systemsettings.exe",
            "securityhealthsystray.exe",
            "securityhealthservice.exe",
            "msmpeng.exe",
            "smartscreen.exe",
            "searchindexer.exe",
            "startmenuexperiencehost.exe",
            "shellexperiencehost.exe",
            "systemd",
            "init",
            "dbus-daemon",
            "xorg",
            "xwayland",
            "gnome-shell",
            "kwin_x11",
            "kwin_wayland",
            "pulseaudio",
            "pipewire",
            "wireplumber",
        }
    )
)


def is_protected_process(process_name: str, app_id: str = "", app_name: str = "") -> bool:
    pname = (process_name or "").strip().lower()
    if pname in PROTECTED_SYSTEM_EXECUTABLES or is_protected_executable(pname):
        return True
    if app_id or app_name:
        if is_protected_app_rule(app_id, app_name):
            return True
    return False


def is_lock_exempt_process(process_name: str, app_id: str = "", app_name: str = "") -> bool:
    pname = (process_name or "").strip().lower()
    if pname in LOCK_EXEMPT_SYSTEM_EXECUTABLES or is_protected_process(pname, app_id, app_name):
        return True
    return False


@dataclass(frozen=True)
class ProcessRuleMatch:
    rule_id: str
    rule_name: str
    category: str
    matched_by: str  # "sha256" | "process_name" | "category_budget" | "device_lock"
    matched_sha256: str | None
    process_name: str
    executable_path: str | None
    reason: str
    duration_label: str | None


def _get_rule_field(rule: Any, attr: str, default: Any = None) -> Any:
    if isinstance(rule, dict):
        return rule.get(attr, default)
    return getattr(rule, attr, default)


_SHA256_CACHE: dict[str, tuple[int, int, str]] = {}
_SHA256_CACHE_LOCK = Lock()


def normalize_sha256_list(values: list[str] | tuple[str, ...] | None) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in values or []:
        candidate = str(raw or "").strip().lower()
        if len(candidate) != 64:
            continue
        if any(ch not in "0123456789abcdef" for ch in candidate):
            continue
        if candidate not in seen:
            seen.add(candidate)
            cleaned.append(candidate)
    return cleaned


def compute_file_sha256(file_path: str | Path) -> str | None:
    try:
        path_obj = Path(file_path)
        st = path_obj.stat()
        if not path_obj.is_file():
            return None
        cache_key = str(path_obj)
        with _SHA256_CACHE_LOCK:
            cached = _SHA256_CACHE.get(cache_key)
            if cached and cached[0] == st.st_size and cached[1] == st.st_mtime_ns:
                return cached[2]

        digest = hashlib.sha256()
        with path_obj.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
        hex_digest = digest.hexdigest().lower()

        with _SHA256_CACHE_LOCK:
            if len(_SHA256_CACHE) >= 2048:
                _SHA256_CACHE.clear()
            _SHA256_CACHE[cache_key] = (st.st_size, st.st_mtime_ns, hex_digest)
        return hex_digest
    except OSError:
        return None


def match_executable_against_rules(
    *,
    process_name: str,
    executable_path: str | None,
    sha256_hex: str | None,
    app_rules: list[Any],
    locked_categories: set[str] | frozenset[str] | None = None,
    device_locked: bool = False,
) -> ProcessRuleMatch | None:
    """
    Match a running executable against policy rules using BOTH SHA-256 binary digest
    and process executable name.

    SHA-256 matching runs FIRST across all rules so that even if a user renames
    a blocked binary (e.g. `notepad.exe` -> `game.exe`), it is still accurately identified
    and blocked with the original rule's name and reason.

    When `device_locked=True`, ALL non-exempt user applications (including study apps
    and unregistered executables) are blocked and terminated immediately.
    """
    pname_lower = (process_name or "").strip().lower()
    exe_sha = (sha256_hex or "").strip().lower() or None
    locked_cats = set(locked_categories or ())

    if not pname_lower and not exe_sha:
        return None
    if is_protected_process(pname_lower):
        return None
    if device_locked and is_lock_exempt_process(pname_lower):
        return None

    # Pass 1: SHA-256 binary fingerprint match (immune to file renaming)
    if exe_sha:
        for rule in app_rules:
            rule_id = str(_get_rule_field(rule, "id", "") or "")
            rule_name = str(_get_rule_field(rule, "name", "") or "")
            category = str(_get_rule_field(rule, "category", "") or "")
            enabled = bool(_get_rule_field(rule, "enabled", True))
            if is_protected_process(pname_lower, rule_id, rule_name):
                continue

            hashes = {
                str(h).strip().lower()
                for h in (_get_rule_field(rule, "sha256Hashes", None) or [])
                if str(h).strip()
            }
            if exe_sha in hashes:
                category_locked = category in locked_cats
                if (not enabled) or category_locked or device_locked:
                    reason = (
                        str(_get_rule_field(rule, "blockReason", "") or "").strip()
                        or (
                            "Thiết bị đang ở trạng thái Khóa — toàn bộ ứng dụng bị tạm dừng (chỉ mở ngoại lệ khẩn cấp 111/112/113/114/115)."
                            if device_locked and enabled and not category_locked
                            else f"Nhóm ứng dụng “{category}” đã hết ngân sách hôm nay."
                            if category_locked
                            else f"Ứng dụng “{rule_name}” đang bị phụ huynh tạm khóa (nhận diện qua mã SHA-256 ngay cả khi đổi tên tệp)."
                        )
                    )
                    dur = (
                        "Đang khóa thiết bị"
                        if device_locked and enabled and not category_locked
                        else "Hết ngân sách nhóm hôm nay"
                        if category_locked and enabled
                        else _get_rule_field(rule, "blockDurationLabel", None)
                    )
                    return ProcessRuleMatch(
                        rule_id=rule_id,
                        rule_name=rule_name,
                        category=category,
                        matched_by=(
                            "device_lock"
                            if device_locked and enabled and not category_locked
                            else "sha256"
                        ),
                        matched_sha256=exe_sha,
                        process_name=process_name,
                        executable_path=executable_path,
                        reason=reason,
                        duration_label=dur,
                    )
                # Explicitly matched an enabled allowlist rule via SHA-256
                return None

    # Pass 2: Executable filename match
    for rule in app_rules:
        rule_id = str(_get_rule_field(rule, "id", "") or "")
        rule_name = str(_get_rule_field(rule, "name", "") or "")
        category = str(_get_rule_field(rule, "category", "") or "")
        enabled = bool(_get_rule_field(rule, "enabled", True))
        if is_protected_process(pname_lower, rule_id, rule_name):
            continue

        exe_names = {
            str(n).strip().lower()
            for n in (_get_rule_field(rule, "executableNames", None) or [])
            if str(n).strip()
        }
        pname_variants = (
            {pname_lower, pname_lower.removesuffix(".exe")}
            if pname_lower.endswith(".exe")
            else {pname_lower, f"{pname_lower}.exe"}
        )
        if pname_lower and bool(pname_variants & exe_names):
            category_locked = category in locked_cats
            if (not enabled) or category_locked or device_locked:
                reason = (
                    str(_get_rule_field(rule, "blockReason", "") or "").strip()
                    or (
                        f"Máy đang bị khóa — tạm đóng “{rule_name}” ({process_name}). Con có thể bấm Xin thêm giờ nếu cần."
                        if device_locked and enabled and not category_locked
                        else f"Nhóm ứng dụng “{category}” đã hết ngân sách hôm nay."
                        if category_locked
                        else f"Ứng dụng “{rule_name}” ({process_name}) đang bị phụ huynh tạm khóa."
                    )
                )
                dur = (
                    "Đang khóa thiết bị"
                    if device_locked and enabled and not category_locked
                    else "Hết ngân sách nhóm hôm nay"
                    if category_locked and enabled
                    else _get_rule_field(rule, "blockDurationLabel", None)
                )
                return ProcessRuleMatch(
                    rule_id=rule_id,
                    rule_name=rule_name,
                    category=category,
                    matched_by=(
                        "device_lock"
                        if device_locked and enabled and not category_locked
                        else "category_budget"
                        if category_locked and enabled
                        else "process_name"
                    ),
                    matched_sha256=exe_sha,
                    process_name=process_name,
                    executable_path=executable_path,
                    reason=reason,
                    duration_label=dur,
                )

    # Pass 3: Strict lockdown blocks ANY non-exempt user executable (even unlisted apps)
    if device_locked and pname_lower and not is_lock_exempt_process(pname_lower):
        return ProcessRuleMatch(
            rule_id=f"lock-{pname_lower}",
            rule_name=process_name,
            category="Khóa thiết bị",
            matched_by="device_lock",
            matched_sha256=exe_sha,
            process_name=process_name,
            executable_path=executable_path,
            reason=(
                f"Máy đang bị khóa — không thể mở “{process_name}” lúc này. "
                "Toàn bộ ứng dụng và trình duyệt đều bị tạm đóng (chỉ giữ liên lạc khẩn cấp 111/112/113/114/115)."
            ),
            duration_label="Đang khóa thiết bị",
        )

    return None
