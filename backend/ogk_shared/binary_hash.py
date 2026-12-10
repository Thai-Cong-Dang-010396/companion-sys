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
            "openconsole.exe",
            "fontdrvhost.exe",
            "ctfmon.exe",
            "audiodg.exe",
            "spoolsv.exe",
            "dllhost.exe",
            "rundll32.exe",
            "regsvr32.exe",
            "msiexec.exe",
            "wudfhost.exe",
            "taskhostw.exe",
            "sihost.exe",
            "runtimebroker.exe",
            "backgroundtaskhost.exe",
            "applicationframehost.exe",
            "aggregatorhost.exe",
            "crossdeviceservice.exe",
            "systemsettings.exe",
            "securityhealthsystray.exe",
            "securityhealthservice.exe",
            "msmpeng.exe",
            "smartscreen.exe",
            "searchindexer.exe",
            "searchhost.exe",
            "searchprotocolhost.exe",
            "searchfilterhost.exe",
            "startmenuexperiencehost.exe",
            "shellexperiencehost.exe",
            "wmiprvse.exe",
            "wmiapsrv.exe",
            "ngentask.exe",
            "ngen.exe",
            "mscorsvw.exe",
            "werfault.exe",
            "werfaultsecure.exe",
            "wermgr.exe",
            "compattelrunner.exe",
            "tiworker.exe",
            "trustedinstaller.exe",
            "wuauclt.exe",
            "usoclient.exe",
            "musnotification.exe",
            "sppsvc.exe",
            "vssvc.exe",
            "dashost.exe",
            "wlanext.exe",
            "wbengine.exe",
            "vm3dservice.exe",
            "vmtoolsd.exe",
            "vmwaretray.exe",
            "vmwareuser.exe",
            "vboxservice.exe",
            "vboxtray.exe",
            "nvcontainer.exe",
            "nvdisplay.container.exe",
            "igfxem.exe",
            "igfxcuiservice.exe",
            "rtkauduservice64.exe",
            "nahimicservice.exe",
            "esif_uf.exe",
            "dptf_helper.exe",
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


BROWSER_EXECUTABLES: frozenset[str] = frozenset(
    {
        "chrome",
        "chrome.exe",
        "msedge",
        "msedge.exe",
        "firefox",
        "firefox.exe",
        "brave",
        "brave.exe",
        "coccoc",
        "coccoc.exe",
        "browser",
        "browser.exe",
        "opera",
        "opera.exe",
        "vivaldi",
        "vivaldi.exe",
        "arc",
        "arc.exe",
        "chromium",
        "chromium.exe",
        "safari",
        "msedgewebview2.exe",
    }
)


def is_browser_executable(process_name: str) -> bool:
    pname = (process_name or "").strip().lower()
    if not pname:
        return False
    return pname in BROWSER_EXECUTABLES or pname.removesuffix(".exe") in BROWSER_EXECUTABLES


def is_protected_process(process_name: str, app_id: str = "", app_name: str = "") -> bool:
    pname = (process_name or "").strip().lower()
    if pname in PROTECTED_SYSTEM_EXECUTABLES or is_protected_executable(pname):
        return True
    if app_id or app_name:
        if is_protected_app_rule(app_id, app_name):
            return True
    return False


def is_lock_exempt_process(
    process_name: str,
    app_id: str = "",
    app_name: str = "",
    executable_path: str | None = None,
) -> bool:
    pname = (process_name or "").strip().lower()
    if pname in LOCK_EXEMPT_SYSTEM_EXECUTABLES or is_protected_process(pname, app_id, app_name):
        return True
    if pname and is_os_or_system_application(exe_name=pname, exe_path=executable_path):
        return True
    return False


_OS_BUILTIN_APP_EXECUTABLES: frozenset[str] = frozenset(
    {
        "notepad.exe",
        "mspaint.exe",
        "calc.exe",
        "calculator.exe",
        "calculatorapp.exe",
        "wordpad.exe",
        "write.exe",
        "snippingtool.exe",
        "screenclippinghost.exe",
        "charmap.exe",
        "regedit.exe",
        "taskmgr.exe",
        "control.exe",
        "mmc.exe",
        "perfmon.exe",
        "resmon.exe",
        "dxdiag.exe",
        "msinfo32.exe",
        "magnify.exe",
        "narrator.exe",
        "osk.exe",
        "mstsc.exe",
        "cleanmgr.exe",
        "dfrgui.exe",
        "defrag.exe",
        "eventvwr.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wt.exe",
        "windowsterminal.exe",
        "openconsole.exe",
        "conhost.exe",
        "dllhost.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "msiexec.exe",
        "taskhostw.exe",
        "sihost.exe",
        "ctfmon.exe",
        "fontdrvhost.exe",
        "searchindexer.exe",
        "searchhost.exe",
        "searchapp.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "runtimebroker.exe",
        "backgroundtaskhost.exe",
        "applicationframehost.exe",
        "systemsettings.exe",
        "smartscreen.exe",
        "securityhealthservice.exe",
        "securityhealthsystray.exe",
        "msmpeng.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "wudfhost.exe",
        "werfault.exe",
        "crashpad_handler.exe",
        "msedgewebview2.exe",
        "msedgeupdate.exe",
        "microsoftedgeupdate.exe",
        "googleupdate.exe",
        "widgets.exe",
        "widgetservice.exe",
        "yourphone.exe",
        "cortana.exe",
        "copilot.exe",
        "gamebar.exe",
        "gamebarftserver.exe",
        "onedrive.exe",
        "onedrivesetup.exe",
        "wsl.exe",
        "bash.exe",
        "updater.exe",
        "update.exe",
        "uninstall.exe",
        "uninst.exe",
        "unins000.exe",
        "setup.exe",
        "bash",
        "sh",
        "dash",
        "zsh",
        "fish",
        "python",
        "python3",
        "python.exe",
        "python3.exe",
        "pythonw.exe",
        "node",
        "node.exe",
        "tsx",
        "uvicorn",
        "uvicorn.exe",
        "systemd",
        "dbus-daemon",
        "init",
        "udevd",
        "gnome-control-center",
        "gnome-terminal",
        "gnome-terminal-server",
        "gnome-system-monitor",
        "gnome-calculator",
        "gnome-characters",
        "gnome-disks",
        "gnome-logs",
        "gnome-font-viewer",
        "gnome-screenshot",
        "gnome-software",
        "nautilus",
        "thunar",
        "dolphin",
        "konsole",
        "xfce4-terminal",
        "xterm",
        "lxterminal",
        "mate-terminal",
        "yelp",
        "update-manager",
        "software-properties-gtk",
        "baobab",
        "seahorse",
        "nm-connection-editor",
        "pavucontrol",
        "system-config-printer",
        "gparted",
        "synaptic",
        "xdg-desktop-portal",
    }
)

_OS_DISPLAY_NOISE_TOKENS: tuple[str, ...] = (
    "redistributable",
    "microsoft visual c++",
    "microsoft .net",
    ".net desktop runtime",
    ".net runtime",
    "asp.net",
    "windows sdk",
    "windows software development kit",
    "windows driver",
    "driver package",
    "windows update",
    "security update",
    "update for windows",
    "microsoft update health",
    "edge webview2",
    "webview2 runtime",
    "google update",
    "microsoft edge update",
    "windows terminal",
    "windows subsystem for linux",
    "windows accessories",
    "windows administrative tools",
    "realtek",
    "intel(r) graphics",
    "intel(r) management",
    "amd chipset",
    "nvidia physx",
    "nvidia frameview",
    "vulkan runtime",
    "directx",
    "crashreport",
)

_OS_PATH_SEGMENTS: tuple[str, ...] = (
    "\\windows\\",
    "/windows/",
    "\\winsxs\\",
    "\\microsoft.net\\",
    "\\systemapps\\",
    "\\immersivecontrolpanel\\",
    "\\programdata\\package cache\\",
    "\\program files\\vmware\\",
    "\\program files (x86)\\vmware\\",
    "\\program files\\oracle\\virtualbox guest additions\\",
    "\\program files\\common files\\microsoft shared\\",
    "/system/",
    "/library/apple/",
    "/sbin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/usr/lib/systemd/",
    "/snap/core",
    "/snap/bare",
    "/snap/snapd",
)

_UWP_OS_APP_MARKERS: tuple[str, ...] = (
    "windowsapps\\microsoft.windowscalculator",
    "windowsapps\\microsoft.windowsnotepad",
    "windowsapps\\microsoft.paint",
    "windowsapps\\microsoft.windowscamera",
    "windowsapps\\microsoft.screensketch",
    "windowsapps\\microsoft.windowsterminal",
    "windowsapps\\microsoft.windowsalarms",
    "windowsapps\\microsoft.bingweather",
    "windowsapps\\microsoft.bingnews",
    "windowsapps\\microsoft.gethelp",
    "windowsapps\\microsoft.getstarted",
    "windowsapps\\microsoft.windowsfeedbackhub",
    "windowsapps\\microsoft.people",
    "windowsapps\\microsoft.yourphone",
    "windowsapps\\microsoft.sechealthui",
    "windowsapps\\microsoft.storepurchaseapp",
    "windowsapps\\microsoft.windowsstore",
    "windowsapps\\microsoft.microsoftstickynotes",
    "windowsapps\\microsoft.zunevideo",
    "windowsapps\\microsoft.zunemusic",
    "windowsapps\\microsoft.soundrecorder",
    "windowsapps\\microsoft.copilot",
    "windowsapps\\microsoft.widgetsplatformruntime",
    "windowsapps\\microsoft.xboxgamingoverlay",
    "windowsapps\\microsoft.xboxgamecallableui",
    "windowsapps\\microsoft.edge.gameassist",
    "windowsapps\\microsoft.onedrivesync",
    "windowsapps\\microsoft.vclibs",
    "windowsapps\\microsoft.ui.xaml",
    "windowsapps\\microsoft.net.",
)


def is_os_or_system_application(
    exe_name: str,
    exe_path: str | None = None,
    display_name: str = "",
    publisher: str = "",
    desktop_categories: str = "",
) -> bool:
    """
    Returns True for operating-system utilities, built-in OS tools (Notepad, Calc, Paint,
    Terminal, Control Panel, GNOME Settings, Finder...), drivers, runtimes, installers,
    and daemon processes so Parent app discovery only lists real user-installed apps.
    """
    lower = (exe_name or "").strip().lower()
    if not lower:
        return True
    if (
        lower in PROTECTED_SYSTEM_EXECUTABLES
        or lower in LOCK_EXEMPT_SYSTEM_EXECUTABLES
        or lower in _OS_BUILTIN_APP_EXECUTABLES
        or is_protected_process(lower)
        or is_protected_executable(lower)
    ):
        return True
    if any(
        bad in lower
        for bad in ("unins", "setup", "installer", "redist", "vcredist", "crashreport", "helper")
    ):
        return True
    if lower.endswith(("service.exe", "svc.exe")):
        return True
    if lower.startswith("python3.") or lower.startswith("systemd-"):
        return True

    path_norm = (exe_path or "").strip().lower().replace("/", "\\")
    path_posix = (exe_path or "").strip().lower().replace("\\", "/")
    if path_posix:
        for seg in _OS_PATH_SEGMENTS:
            seg_posix = seg.replace("\\", "/")
            if seg_posix in path_posix:
                return True
        for uwp in _UWP_OS_APP_MARKERS:
            if uwp in path_norm:
                return True
        if path_posix.startswith("/bin/") and lower in _OS_BUILTIN_APP_EXECUTABLES:
            return True

    d_low = (display_name or "").strip().lower()
    if d_low:
        if any(tok in d_low for tok in _OS_DISPLAY_NOISE_TOKENS):
            return True
        if d_low.startswith("kb") and len(d_low) >= 7 and d_low[2:7].isdigit():
            return True
        if d_low in (
            "notepad",
            "notepad / ghi chú",
            "paint",
            "calculator",
            "snipping tool",
            "windows terminal",
            "command prompt",
            "registry editor",
            "task manager",
            "control panel",
            "system settings",
            "activity monitor",
            "finder",
            "terminal",
            "disk utility",
        ):
            return True

    pub_low = (publisher or "").strip().lower()
    if pub_low and "microsoft" in pub_low:
        if any(tok in d_low for tok in ("sdk", "runtime", "driver", "update", "webview", "toolkit", "windows ")):
            return True

    cat_low = (desktop_categories or "").strip().lower()
    if cat_low:
        cat_tokens = {c.strip() for c in cat_low.split(";") if c.strip()}
        os_cats = {
            "system",
            "settings",
            "desktopsettings",
            "hardwaresettings",
            "packagemanager",
            "x-gnome-systemsettings",
        }
        keep_cats = {
            "education",
            "office",
            "development",
            "webbrowser",
            "game",
            "audiovideo",
            "audio",
            "video",
            "graphics",
            "network",
        }
        if (cat_tokens & os_cats) and not (cat_tokens & keep_cats):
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
    protected_browser_names: set[str] | frozenset[str] | None = None,
) -> ProcessRuleMatch | None:
    """
    Match a running executable against policy rules using BOTH SHA-256 binary digest
    and process executable name.

    SHA-256 matching runs FIRST across all rules so that even if a user renames
    a blocked binary (e.g. `notepad.exe` -> `game.exe`), it is still accurately identified
    and blocked with the original rule's name and reason.

    When `device_locked=True`, non-exempt user applications are blocked and terminated
    immediately, while browsers remain runnable so the child can view `http://localhost:3000`
    (strict lock screen + "Xin thêm giờ") and safety exceptions while LocalDnsProxyServer
    at `127.0.0.1:53` blocks external websites.
    """
    pname_lower = (process_name or "").strip().lower()
    exe_sha = (sha256_hex or "").strip().lower() or None
    locked_cats = set(locked_categories or ())
    protected_browsers = {str(b).strip().lower() for b in (protected_browser_names or ())}

    if not pname_lower and not exe_sha:
        return None
    if is_protected_process(pname_lower):
        return None
    if device_locked and is_lock_exempt_process(pname_lower, executable_path=executable_path):
        return None
    if pname_lower and (
        pname_lower in protected_browsers
        or pname_lower.removesuffix(".exe") in protected_browsers
        or f"{pname_lower}.exe" in protected_browsers
    ):
        return None

    is_browser = is_browser_executable(pname_lower)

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
                effective_device_lock = device_locked and not is_browser
                effective_cat_lock = category_locked and not (is_browser and device_locked)
                if (not enabled) or effective_cat_lock or effective_device_lock:
                    reason = (
                        str(_get_rule_field(rule, "blockReason", "") or "").strip()
                        or (
                            "Thiết bị đang ở trạng thái Khóa — toàn bộ ứng dụng bị tạm dừng (trình duyệt chỉ giữ mở localhost:3000 và ngoại lệ 111/112/113/114/115)."
                            if effective_device_lock and enabled and not effective_cat_lock
                            else f"Nhóm ứng dụng “{category}” đã hết ngân sách hôm nay."
                            if effective_cat_lock
                            else f"Ứng dụng “{rule_name}” đang bị phụ huynh tạm khóa (nhận diện qua mã SHA-256 ngay cả khi đổi tên tệp)."
                        )
                    )
                    dur = (
                        "Đang khóa thiết bị"
                        if effective_device_lock and enabled and not effective_cat_lock
                        else "Hết ngân sách nhóm hôm nay"
                        if effective_cat_lock and enabled
                        else _get_rule_field(rule, "blockDurationLabel", None)
                    )
                    return ProcessRuleMatch(
                        rule_id=rule_id,
                        rule_name=rule_name,
                        category=category,
                        matched_by=(
                            "device_lock"
                            if effective_device_lock and enabled and not effective_cat_lock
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
            effective_device_lock = device_locked and not is_browser
            effective_cat_lock = category_locked and not (is_browser and device_locked)
            if (not enabled) or effective_cat_lock or effective_device_lock:
                reason = (
                    str(_get_rule_field(rule, "blockReason", "") or "").strip()
                    or (
                        f"Máy đang bị khóa — tạm đóng “{rule_name}” ({process_name}). Con có thể bấm Xin thêm giờ nếu cần."
                        if effective_device_lock and enabled and not effective_cat_lock
                        else f"Nhóm ứng dụng “{category}” đã hết ngân sách hôm nay."
                        if effective_cat_lock
                        else f"Ứng dụng “{rule_name}” ({process_name}) đang bị phụ huynh tạm khóa."
                    )
                )
                dur = (
                    "Đang khóa thiết bị"
                    if effective_device_lock and enabled and not effective_cat_lock
                    else "Hết ngân sách nhóm hôm nay"
                    if effective_cat_lock and enabled
                    else _get_rule_field(rule, "blockDurationLabel", None)
                )
                return ProcessRuleMatch(
                    rule_id=rule_id,
                    rule_name=rule_name,
                    category=category,
                    matched_by=(
                        "device_lock"
                        if effective_device_lock and enabled and not effective_cat_lock
                        else "category_budget"
                        if effective_cat_lock and enabled
                        else "process_name"
                    ),
                    matched_sha256=exe_sha,
                    process_name=process_name,
                    executable_path=executable_path,
                    reason=reason,
                    duration_label=dur,
                )

    # Pass 3: Strict lockdown blocks non-exempt, non-browser user executables (browsers stay open
    # for localhost:3000 lock UI while DNS Proxy 127.0.0.1:53 blocks external websites).
    if (
        device_locked
        and pname_lower
        and not is_lock_exempt_process(pname_lower, executable_path=executable_path)
        and not is_browser
    ):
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
                "Các ứng dụng cá nhân bị tạm đóng (chỉ giữ liên lạc khẩn cấp 111/112/113/114/115 và cổng Xin thêm giờ localhost:3000)."
            ),
            duration_label="Đang khóa thiết bị",
        )

    return None
