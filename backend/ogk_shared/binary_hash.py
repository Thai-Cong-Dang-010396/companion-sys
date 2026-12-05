from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Any

from ogk_shared.safety_policy import is_protected_app_rule

# Cache mapping (resolved_path, size_bytes, mtime_ns) -> lowercase sha256 hex digest
_HASH_CACHE: dict[tuple[str, int, int], str] = {}
_HASH_CACHE_LOCK = Lock()
_MAX_CACHE_ENTRIES = 1024


def compute_file_sha256(file_path: str | Path, *, use_cache: bool = True) -> str | None:
    """Compute lowercase SHA-256 hex digest of an executable file using 64KB streaming reads."""
    if not file_path:
        return None
    try:
        path = Path(file_path)
        if not path.is_file():
            return None
        resolved = str(path.resolve())
        stat = path.stat()
        cache_key = (resolved, int(stat.st_size), int(stat.st_mtime_ns))
    except OSError:
        return None

    if use_cache:
        with _HASH_CACHE_LOCK:
            cached = _HASH_CACHE.get(cache_key)
            if cached is not None:
                return cached

    hasher = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
    except OSError:
        return None

    digest = hasher.hexdigest().lower()
    if use_cache:
        with _HASH_CACHE_LOCK:
            if len(_HASH_CACHE) >= _MAX_CACHE_ENTRIES:
                _HASH_CACHE.clear()
            _HASH_CACHE[cache_key] = digest
    return digest


def normalize_sha256_list(values: list[str] | tuple[str, ...] | None) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for raw in values or []:
        cleaned = str(raw or "").strip().lower()
        if len(cleaned) == 64 and all(c in "0123456789abcdef" for c in cleaned):
            if cleaned not in seen:
                seen.add(cleaned)
                result.append(cleaned)
    return result


# Protected OS/system/emergency binaries that OGK-Agent MUST never terminate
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


def is_protected_process(process_name: str, app_id: str = "", app_name: str = "") -> bool:
    pname = (process_name or "").strip().lower()
    if pname in PROTECTED_SYSTEM_EXECUTABLES:
        return True
    if app_id or app_name:
        if is_protected_app_rule(app_id, app_name):
            return True
    return False


@dataclass(frozen=True)
class ProcessRuleMatch:
    rule_id: str
    rule_name: str
    category: str
    matched_by: str  # "sha256" | "process_name" | "category_budget"
    matched_sha256: str | None
    process_name: str
    executable_path: str | None
    reason: str
    duration_label: str | None


def _get_rule_field(rule: Any, attr: str, default: Any = None) -> Any:
    if isinstance(rule, dict):
        return rule.get(attr, default)
    return getattr(rule, attr, default)


def match_executable_against_rules(
    *,
    process_name: str,
    executable_path: str | None,
    sha256_hex: str | None,
    app_rules: list[Any],
    locked_categories: set[str] | frozenset[str] | None = None,
) -> ProcessRuleMatch | None:
    """
    Match a running executable against policy rules using BOTH SHA-256 binary digest
    and process executable name.

    SHA-256 matching runs FIRST across all rules so that even if a user renames
    a blocked binary (e.g. `notepad.exe` -> `game.exe`), it is still accurately identified
    and blocked with the original rule's name and reason.
    """
    pname_lower = (process_name or "").strip().lower()
    exe_sha = (sha256_hex or "").strip().lower() or None
    locked_cats = set(locked_categories or ())

    if not pname_lower and not exe_sha:
        return None
    if is_protected_process(pname_lower):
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
                if (not enabled) or category_locked:
                    reason = (
                        str(_get_rule_field(rule, "blockReason", "") or "").strip()
                        or (
                            f"Nhóm ứng dụng “{category}” đã hết ngân sách hôm nay."
                            if category_locked
                            else f"Ứng dụng “{rule_name}” đang bị phụ huynh tạm khóa (nhận diện qua mã SHA-256 ngay cả khi đổi tên tệp)."
                        )
                    )
                    dur = (
                        "Hết ngân sách nhóm hôm nay"
                        if category_locked and enabled
                        else _get_rule_field(rule, "blockDurationLabel", None)
                    )
                    return ProcessRuleMatch(
                        rule_id=rule_id,
                        rule_name=rule_name,
                        category=category,
                        matched_by="sha256",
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
            if (not enabled) or category_locked:
                reason = (
                    str(_get_rule_field(rule, "blockReason", "") or "").strip()
                    or (
                        f"Nhóm ứng dụng “{category}” đã hết ngân sách hôm nay."
                        if category_locked
                        else f"Ứng dụng “{rule_name}” ({process_name}) đang bị phụ huynh tạm khóa."
                    )
                )
                dur = (
                    "Hết ngân sách nhóm hôm nay"
                    if category_locked and enabled
                    else _get_rule_field(rule, "blockDurationLabel", None)
                )
                return ProcessRuleMatch(
                    rule_id=rule_id,
                    rule_name=rule_name,
                    category=category,
                    matched_by="category_budget" if category_locked and enabled else "process_name",
                    matched_sha256=exe_sha,
                    process_name=process_name,
                    executable_path=executable_path,
                    reason=reason,
                    duration_label=dur,
                )

    return None
