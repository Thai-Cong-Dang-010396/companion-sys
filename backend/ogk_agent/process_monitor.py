from __future__ import annotations

import hashlib
import os
import platform
import plistlib
import re
import shutil
import sys
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import psutil

from ogk_shared.binary_hash import (
    PROTECTED_SYSTEM_EXECUTABLES,
    compute_file_sha256,
    is_protected_process,
    match_executable_against_rules,
)
from ogk_shared.safety_policy import (
    is_protected_app_rule,
    is_protected_executable,
    is_protected_web_category,
)
from ogk_shared.schemas import (
    AgentAllowedCategorySchema,
    AgentBlockReasonSchema,
    AppCategory,
    AppRuleSchema,
    IconType,
    PolicyBundleSchema,
    WebPolicy,
)


_NOISY_EXECUTABLES: frozenset[str] = frozenset(
    {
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
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "runtimebroker.exe",
        "backgroundtaskhost.exe",
        "applicationframehost.exe",
        "smartscreen.exe",
        "securityhealthservice.exe",
        "securityhealthsystray.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "wudfhost.exe",
        "werfault.exe",
        "crashpad_handler.exe",
        "msedgewebview2.exe",
        "updater.exe",
        "update.exe",
        "uninstall.exe",
        "uninst.exe",
        "unins000.exe",
        "setup.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "bash",
        "sh",
        "dash",
        "zsh",
        "systemd",
        "dbus-daemon",
        "init",
        "udevd",
        "uvicorn",
    }
)

_BROWSER_TOKENS = (
    "chrome",
    "msedge",
    "firefox",
    "brave",
    "opera",
    "coccoc",
    "chromium",
    "vivaldi",
    "safari",
    "arc",
    "torbrowser",
)
_GAME_TOKENS = (
    "roblox",
    "minecraft",
    "steam",
    "epicgames",
    "valorant",
    "league",
    "riot",
    "genshin",
    "pubg",
    "fortnite",
    "bluestacks",
    "nox",
    "ldplayer",
    "game",
    "puzzle",
    "garena",
    "unity",
)
_CHAT_TOKENS = (
    "discord",
    "zalo",
    "telegram",
    "messenger",
    "whatsapp",
    "viber",
    "skype",
    "slack",
    "teams",
    "zoom",
)
_VIDEO_TOKENS = (
    "vlc",
    "spotify",
    "potplayer",
    "kmplayer",
    "mpc-hc",
    "mpv",
    "obs",
    "kodi",
    "itunes",
    "totem",
    "netflix",
    "tiktok",
)
_STUDY_TOKENS = (
    "notepad",
    "word",
    "winword",
    "excel",
    "powerpnt",
    "onenote",
    "libreoffice",
    "soffice",
    "geogebra",
    "anki",
    "scratch",
    "code",
    "vscode",
    "pycharm",
    "calc",
    "mspaint",
    "acrobat",
    "foxit",
    "sumatrapdf",
    "math",
    "study",
)


def classify_discovered_app(
    display_name: str,
    exe_name: str,
    exe_path: str | None = None,
    desktop_categories: str = "",
) -> tuple[AppCategory, IconType]:
    hay = " ".join(
        [
            (display_name or "").lower(),
            (exe_name or "").lower(),
            (exe_path or "").lower(),
            (desktop_categories or "").lower(),
        ]
    )
    if any(tok in hay for tok in _BROWSER_TOKENS) or "webbrowser" in hay:
        return "Trình duyệt", "browser"
    if any(tok in hay for tok in _GAME_TOKENS) or "game;" in hay or ";game" in hay:
        return "Game", "game"
    if any(tok in hay for tok in ("zoom", "teams")):
        return "Học tập", "chat"
    if any(tok in hay for tok in _CHAT_TOKENS):
        return "Giải trí", "chat"
    if any(tok in hay for tok in _VIDEO_TOKENS) or "audio" in hay or "video" in hay:
        return "Giải trí", "video"
    if any(tok in hay for tok in _STUDY_TOKENS) or "education" in hay or "office" in hay:
        return "Học tập", "math"
    return "Giải trí", "math"


def _is_noisy_executable(exe_name: str, display_name: str = "") -> bool:
    lower = (exe_name or "").strip().lower()
    if not lower:
        return True
    if lower in PROTECTED_SYSTEM_EXECUTABLES or lower in _NOISY_EXECUTABLES:
        return True
    if is_protected_process(lower) or is_protected_executable(lower):
        return True
    if any(
        bad in lower
        for bad in ("unins", "setup", "installer", "redist", "vcredist", "crashreport", "helper")
    ):
        return True
    d_low = (display_name or "").lower()
    if any(bad in d_low for bad in ("redistributable", "runtime", "sdk", "driver")):
        return True
    return False


def _clean_windows_exe_spec(raw: str | None) -> Path | None:
    if not raw:
        return None
    val = str(raw).strip()
    if not val:
        return None
    # Strip icon index like ",0" or ",-101"
    val = re.sub(r",\s*-?\d+\s*$", "", val).strip()
    if val.startswith('"'):
        parts = val.split('"')
        if len(parts) >= 2:
            val = parts[1].strip()
    else:
        match = re.match(r"^(.+?\.exe)(?:\s+.*)?$", val, flags=re.IGNORECASE)
        if match:
            val = match.group(1).strip()
    val = os.path.expandvars(val)
    if not val.lower().endswith(".exe"):
        return None
    p = Path(val)
    return p if p.is_file() else None


def _pick_exe_from_install_dir(install_dir: str | None, display_name: str) -> Path | None:
    if not install_dir:
        return None
    root = Path(os.path.expandvars(str(install_dir).strip().strip('"')))
    if not root.is_dir():
        return None
    try:
        exes = [
            p
            for p in root.iterdir()
            if p.is_file()
            and p.suffix.lower() == ".exe"
            and not _is_noisy_executable(p.name, display_name)
        ]
    except OSError:
        return None
    if not exes:
        return None
    norm_disp = re.sub(r"[^a-z0-9]", "", display_name.lower())
    for p in exes:
        if norm_disp and norm_disp[:6] in re.sub(r"[^a-z0-9]", "", p.stem.lower()):
            return p
    return sorted(exes, key=lambda x: x.name.lower())[0]


def _make_discovered_app_id(exe_name: str, exe_path: str | None) -> str:
    stem = re.sub(r"[^a-z0-9]+", "-", exe_name.lower()).strip("-") or "app"
    if exe_name.lower() == "notepad.exe":
        return "app-notepad"
    digest = hashlib.sha1((exe_path or exe_name).lower().encode("utf-8")).hexdigest()[:6]
    return f"os-{stem[:28]}-{digest}"


def _scan_windows_installed_apps() -> list[dict[str, Any]]:
    discovered: list[dict[str, Any]] = []
    if sys.platform != "win32":
        return discovered
    try:
        import winreg
    except ImportError:
        return discovered

    uninstall_roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    for hive, subkey in uninstall_roots:
        try:
            with winreg.OpenKey(hive, subkey) as root_key:
                count = winreg.QueryInfoKey(root_key)[0]
                for i in range(count):
                    try:
                        name_key = winreg.EnumKey(root_key, i)
                        with winreg.OpenKey(root_key, name_key) as app_key:
                            def _q(val_name: str) -> str:
                                try:
                                    v, _ = winreg.QueryValueEx(app_key, val_name)
                                    return str(v or "").strip()
                                except OSError:
                                    return ""

                            if _q("SystemComponent") == "1":
                                continue
                            display_name = _q("DisplayName")
                            if not display_name:
                                continue
                            publisher = _q("Publisher")
                            version = _q("DisplayVersion")
                            exe_file = _clean_windows_exe_spec(_q("DisplayIcon")) or _pick_exe_from_install_dir(
                                _q("InstallLocation"), display_name
                            )
                            if not exe_file:
                                continue
                            if _is_noisy_executable(exe_file.name, display_name):
                                continue
                            discovered.append(
                                {
                                    "name": display_name[:100],
                                    "executableName": exe_file.name.lower(),
                                    "executablePath": str(exe_file),
                                    "publisher": publisher[:80],
                                    "version": version[:40],
                                    "source": "windows_registry",
                                    "desktopCategories": "",
                                }
                            )
                    except OSError:
                        continue
        except OSError:
            continue

    app_path_roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
    ]
    for hive, subkey in app_path_roots:
        try:
            with winreg.OpenKey(hive, subkey) as root_key:
                count = winreg.QueryInfoKey(root_key)[0]
                for i in range(count):
                    try:
                        exe_key_name = winreg.EnumKey(root_key, i)
                        with winreg.OpenKey(root_key, exe_key_name) as app_key:
                            raw_path, _ = winreg.QueryValueEx(app_key, "")
                            exe_file = _clean_windows_exe_spec(str(raw_path or ""))
                            if not exe_file or _is_noisy_executable(exe_file.name):
                                continue
                            friendly = exe_file.stem.replace("_", " ").replace("-", " ").title()
                            discovered.append(
                                {
                                    "name": friendly[:100],
                                    "executableName": exe_file.name.lower(),
                                    "executablePath": str(exe_file),
                                    "publisher": "",
                                    "version": "",
                                    "source": "windows_app_paths",
                                    "desktopCategories": "",
                                }
                            )
                    except OSError:
                        continue
        except OSError:
            continue

    # Ensure standard Windows built-in GUI tools (Notepad, Paint, Calc) appear if present on disk
    win_dir = Path(os.environ.get("SystemRoot") or r"C:\Windows")
    for builtin_exe, friendly in (
        ("notepad.exe", "Notepad / Ghi chú"),
        ("mspaint.exe", "Paint"),
        ("calc.exe", "Calculator"),
    ):
        p = win_dir / "System32" / builtin_exe
        if p.is_file():
            discovered.append(
                {
                    "name": friendly,
                    "executableName": builtin_exe,
                    "executablePath": str(p),
                    "publisher": "Microsoft Windows",
                    "version": "",
                    "source": "os_apps",
                    "desktopCategories": "Office;",
                }
            )
    return discovered


def _scan_posix_installed_apps(extra_search_dirs: list[Path] | tuple[Path, ...] | None = None) -> list[dict[str, Any]]:
    discovered: list[dict[str, Any]] = []
    if sys.platform == "darwin":
        for app_bundle in sorted(Path("/Applications").glob("*.app")):
            plist_path = app_bundle / "Contents" / "Info.plist"
            try:
                if not plist_path.is_file():
                    continue
                with plist_path.open("rb") as fh:
                    info = plistlib.load(fh)
                exec_name = str(info.get("CFBundleExecutable") or "").strip()
                disp_name = str(
                    info.get("CFBundleDisplayName")
                    or info.get("CFBundleName")
                    or app_bundle.stem
                ).strip()
                if not exec_name:
                    continue
                exe_path = app_bundle / "Contents" / "MacOS" / exec_name
                if not exe_path.is_file() or _is_noisy_executable(exe_path.name, disp_name):
                    continue
                discovered.append(
                    {
                        "name": disp_name[:100],
                        "executableName": exe_path.name.lower(),
                        "executablePath": str(exe_path),
                        "publisher": "",
                        "version": str(info.get("CFBundleShortVersionString") or "")[:40],
                        "source": "macos_applications",
                        "desktopCategories": str(info.get("LSApplicationCategoryType") or ""),
                    }
                )
            except Exception:
                continue
        return discovered

    desktop_dirs = [
        Path("/usr/share/applications"),
        Path("/usr/local/share/applications"),
        Path.home() / ".local" / "share" / "applications",
        *[Path(d) for d in (extra_search_dirs or ())],
    ]
    for d in desktop_dirs:
        if not d.is_dir():
            continue
        try:
            files = sorted(d.glob("*.desktop"))
        except OSError:
            continue
        for desktop_file in files:
            try:
                text = desktop_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            name = ""
            exec_cmd = ""
            categories = ""
            no_display = False
            in_entry = False
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if line.startswith("["):
                    in_entry = line == "[Desktop Entry]"
                    continue
                if not in_entry or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                if k == "Name" and not name:
                    name = v.strip()
                elif k == "Exec" and not exec_cmd:
                    exec_cmd = v.strip()
                elif k == "Categories" and not categories:
                    categories = v.strip()
                elif k == "NoDisplay" and v.strip().lower() == "true":
                    no_display = True
            if no_display or not name or not exec_cmd:
                continue
            token = exec_cmd.split()[0].strip('"').strip("'")
            resolved = Path(token) if Path(token).is_file() else (Path(shutil.which(token)) if shutil.which(token) else None)
            if not resolved or not resolved.is_file() or _is_noisy_executable(resolved.name, name):
                continue
            discovered.append(
                {
                    "name": name[:100],
                    "executableName": resolved.name.lower(),
                    "executablePath": str(resolved),
                    "publisher": "",
                    "version": "",
                    "source": "linux_desktop",
                    "desktopCategories": categories,
                }
            )
    return discovered


def discover_installed_and_running_apps(
    *,
    extra_search_dirs: list[Path] | tuple[Path, ...] | None = None,
    process_iter_fn: Callable[[list[str]], Any] | None = None,
    max_apps: int = 60,
) -> list[dict[str, Any]]:
    """
    Scans the child's REAL operating system for installed applications and running user
    processes, computes their real binary SHA-256 digests, and classifies them cleanly
    so OGK-Server and Parent/Child UI display genuine apps from the child's computer.
    """
    by_exe_key: dict[str, dict[str, Any]] = {}

    def _upsert(raw: dict[str, Any], *, is_running: bool = False) -> None:
        exe_name = str(raw.get("executableName") or "").strip().lower()
        exe_path = str(raw.get("executablePath") or "").strip() or None
        if not exe_name or _is_noisy_executable(exe_name, str(raw.get("name") or "")):
            return
        sha_hex = compute_file_sha256(exe_path) if exe_path else None
        key = (exe_path.lower() if exe_path else exe_name)
        existing = by_exe_key.get(key)
        if existing is not None:
            if is_running:
                existing["running"] = True
            if not existing.get("sha256") and sha_hex:
                existing["sha256"] = sha_hex
            if raw.get("publisher") and not existing.get("publisher"):
                existing["publisher"] = raw["publisher"]
            if raw.get("version") and not existing.get("version"):
                existing["version"] = raw["version"]
            if raw.get("source") in ("windows_registry", "linux_desktop", "macos_applications") and existing.get("source") == "running_process":
                existing["name"] = raw["name"]
                existing["source"] = raw["source"]
            return

        display_name = str(raw.get("name") or "").strip() or Path(exe_name).stem.title()
        category, icon_type = classify_discovered_app(
            display_name,
            exe_name,
            exe_path,
            str(raw.get("desktopCategories") or ""),
        )
        by_exe_key[key] = {
            "appId": _make_discovered_app_id(exe_name, exe_path),
            "name": display_name,
            "executableName": exe_name,
            "executablePath": exe_path,
            "sha256": sha_hex,
            "category": category,
            "iconType": icon_type,
            "publisher": str(raw.get("publisher") or ""),
            "version": str(raw.get("version") or ""),
            "running": bool(is_running),
            "source": str(raw.get("source") or "os_apps"),
        }

    if sys.platform == "win32":
        for item in _scan_windows_installed_apps():
            _upsert(item, is_running=False)
    else:
        for item in _scan_posix_installed_apps(extra_search_dirs):
            _upsert(item, is_running=False)

    # Also scan custom dirs directly if provided (useful in cross-platform tests or custom folders)
    for d in extra_search_dirs or ():
        dir_path = Path(d)
        if not dir_path.is_dir():
            continue
        try:
            for p in sorted(dir_path.iterdir()):
                if not p.is_file():
                    continue
                if p.suffix.lower() in (".exe", ".appimage") or os.access(p, os.X_OK):
                    if p.suffix.lower() == ".desktop":
                        continue
                    _upsert(
                        {
                            "name": p.stem.replace("_", " ").replace("-", " ").title(),
                            "executableName": p.name.lower(),
                            "executablePath": str(p),
                            "publisher": "",
                            "version": "",
                            "source": "os_apps",
                            "desktopCategories": "",
                        },
                        is_running=False,
                    )
        except OSError:
            continue

    # Merge currently running processes on the child's machine
    iterator = process_iter_fn or psutil.process_iter
    try:
        for proc in iterator(["pid", "name", "exe"]):
            info = getattr(proc, "info", {}) or {}
            pname = str(info.get("name") or "").strip()
            exe_path = str(info.get("exe") or "").strip() or None
            if not pname or not exe_path:
                continue
            exe_file = Path(exe_path)
            if not exe_file.is_file():
                continue
            if _is_noisy_executable(pname):
                continue
            # Avoid indexing Python interpreter running OGK-Agent itself
            if pname.lower().startswith("python") and os.getpid() == info.get("pid"):
                continue
            _upsert(
                {
                    "name": exe_file.stem.replace("_", " ").replace("-", " ").title(),
                    "executableName": pname.lower(),
                    "executablePath": str(exe_file),
                    "publisher": "",
                    "version": "",
                    "source": "running_process",
                    "desktopCategories": "",
                },
                is_running=True,
            )
    except Exception:
        pass

    # Deduplicate by executableName (prefer running + installed metadata)
    dedup_by_exe: dict[str, dict[str, Any]] = {}
    for entry in by_exe_key.values():
        exe_k = entry["executableName"]
        prev = dedup_by_exe.get(exe_k)
        if prev is None:
            dedup_by_exe[exe_k] = entry
        else:
            if entry["running"]:
                prev["running"] = True
            if not prev.get("sha256") and entry.get("sha256"):
                prev["sha256"] = entry["sha256"]
            if entry["source"] == "windows_registry" and prev["source"] != "windows_registry":
                entry["running"] = prev["running"]
                dedup_by_exe[exe_k] = entry

    items = list(dedup_by_exe.values())
    items.sort(
        key=lambda x: (
            0 if x["running"] else 1,
            0 if x["executableName"] in ("chrome.exe", "msedge.exe", "firefox.exe", "notepad.exe") else 1,
            x["name"].lower(),
        )
    )
    return items[: max(1, int(max_apps))]


def compute_device_fingerprint() -> str:
    """Builds a deterministic machine fingerprint from hostname, OS, and MAC address."""
    raw = f"{platform.node()}|{platform.system()}|{platform.machine()}|{uuid.getnode()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def get_os_idle_seconds() -> int:
    """Returns seconds since last keyboard/mouse input on Windows; 0 fallback on Linux/macOS."""
    if sys.platform != "win32":
        return 0
    try:
        import ctypes

        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            tick_now = ctypes.windll.kernel32.GetTickCount()
            elapsed_ms = (tick_now - lii.dwTime) & 0xFFFFFFFF
            return max(0, int(elapsed_ms // 1000))
    except Exception:
        pass
    return 0


def detect_active_category(
    policy: PolicyBundleSchema, running_executables: list[str] | None = None
) -> AppCategory | None:
    """Detects active AppCategory from running processes, prioritizing metered categories."""
    running_lower: set[str]
    if running_executables is not None:
        running_lower = {exe.lower() for exe in running_executables}
    else:
        running_lower = set()
        try:
            for proc in psutil.process_iter(["name"]):
                name = (proc.info.get("name") or "").strip().lower()
                if name:
                    running_lower.add(name)
        except Exception:
            return None

    matched_categories: set[AppCategory] = set()
    for app in policy.apps:
        if not app.enabled:
            continue
        for exe in app.executableNames:
            if exe.lower() in running_lower:
                matched_categories.add(app.category)
                break

    for priority in ("Game", "Giải trí", "Trình duyệt", "Học tập"):
        if priority in matched_categories:
            return priority  # type: ignore[return-value]
    return None


@dataclass
class ProcessEnforcementReport:
    running_executables: list[str]
    blocked_detected: list[str]
    terminated_pids: list[int]
    matched_events: list[dict[str, Any]] = field(default_factory=list)


def show_native_block_dialog(
    *,
    app_name: str,
    process_name: str,
    reason: str,
    matched_by: str,
    matched_sha256: str | None = None,
    duration_label: str | None = None,
) -> None:
    """
    Non-silent OS notification dialog when a blocked process is terminated on Windows/macOS/Linux.
    Runs asynchronously on a daemon thread so process monitoring never blocks.
    """
    title = f"Người Bạn Đồng Hành — Đã tạm dừng {app_name}"
    hash_line = (
        f"\nNhận diện SHA-256: {matched_sha256[:16]}... (chống đổi tên tệp)"
        if matched_by == "sha256" and matched_sha256
        else ""
    )
    dur_line = f"\nThời gian áp dụng: {duration_label}" if duration_label else ""
    body = (
        f"Ứng dụng “{app_name}” (tiến trình: {process_name}) vừa được đóng theo thỏa thuận gia đình.\n\n"
        f"Lý do từ bố mẹ: {reason}"
        f"{dur_line}{hash_line}\n\n"
        "Con có thể mở ứng dụng Người Bạn Đồng Hành để gửi lời xin bố mẹ mở nếu cần cho việc học."
    )

    def _display() -> None:
        try:
            if sys.platform == "win32":
                import ctypes

                # MB_OK (0x0) | MB_ICONINFORMATION (0x40) | MB_TOPMOST (0x40000)
                ctypes.windll.user32.MessageBoxW(None, body, title, 0x00040040)
            elif sys.platform == "darwin":
                import subprocess

                escaped_body = body.replace('"', '\\"').replace("\n", "\\n")
                escaped_title = title.replace('"', '\\"')
                subprocess.run(
                    [
                        "osascript",
                        "-e",
                        f'display dialog "{escaped_body}" with title "{escaped_title}" buttons {{"Đã hiểu"}} default button 1',
                    ],
                    timeout=10.0,
                    check=False,
                )
            elif sys.platform.startswith("linux"):
                import os
                import shutil
                import subprocess

                if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
                    if shutil.which("zenity"):
                        subprocess.run(
                            ["zenity", "--info", "--title", title, "--text", body, "--width=420"],
                            timeout=10.0,
                            check=False,
                        )
                    elif shutil.which("notify-send"):
                        subprocess.run(
                            ["notify-send", "-u", "critical", title, body],
                            timeout=5.0,
                            check=False,
                        )
        except Exception:
            pass

    threading.Thread(target=_display, daemon=True).start()


def _candidate_executable_paths(
    exe_name: str, extra_dirs: list[Path] | tuple[Path, ...] | None = None
) -> list[Path]:
    clean = (exe_name or "").strip()
    if not clean:
        return []
    candidates: list[Path] = []
    which_hit = shutil.which(clean)
    if which_hit:
        candidates.append(Path(which_hit))

    search_dirs: list[Path] = list(extra_dirs or ())
    if sys.platform == "win32":
        win_dir = Path(os.environ.get("SystemRoot") or r"C:\Windows")
        local_app = os.environ.get("LOCALAPPDATA") or ""
        prog_files = os.environ.get("ProgramFiles") or r"C:\Program Files"
        prog_x86 = os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)"
        search_dirs.extend(
            [
                win_dir / "System32",
                win_dir,
                win_dir / "SysWOW64",
            ]
        )
        if local_app:
            search_dirs.append(Path(local_app) / "Microsoft" / "WindowsApps")
        for base in (Path(prog_files), Path(prog_x86)):
            search_dirs.extend(
                [
                    base / "Google" / "Chrome" / "Application",
                    base / "Microsoft" / "Edge" / "Application",
                    base / "Mozilla Firefox",
                    base / "BraveSoftware" / "Brave-Browser" / "Application",
                    base / "VideoLAN" / "VLC",
                ]
            )
    else:
        search_dirs.extend([Path("/usr/bin"), Path("/bin"), Path("/usr/local/bin")])

    for d in search_dirs:
        candidates.append(d / clean)

    unique: list[Path] = []
    seen: set[str] = set()
    for p in candidates:
        key = str(p).lower()
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def hydrate_policy_executable_hashes(
    policy: PolicyBundleSchema,
    *,
    extra_search_dirs: list[Path] | tuple[Path, ...] | None = None,
) -> PolicyBundleSchema:
    """
    Computes and caches real SHA-256 digests of rule executables present on the child's OS
    (e.g. C:\\Windows\\System32\\notepad.exe) so renamed copies such as `game.exe` still match
    their original AppRule via binary SHA-256 even if the policy didn't pre-embed the local hash.
    """
    hydrated_apps: list[AppRuleSchema] = []
    for app in policy.apps:
        merged_hashes = list(app.sha256Hashes or [])
        seen = {h.strip().lower() for h in merged_hashes if h and h.strip()}

        candidate_paths: list[Path] = [
            Path(p) for p in (getattr(app, "executablePaths", None) or []) if p
        ]
        for exe_name in app.executableNames or []:
            candidate_paths.extend(
                _candidate_executable_paths(exe_name, extra_search_dirs)
            )

        for path in candidate_paths:
            digest = compute_file_sha256(path)
            if digest and digest not in seen:
                seen.add(digest)
                merged_hashes.append(digest)

        hydrated_apps.append(app.model_copy(update={"sha256Hashes": merged_hashes}))
    return policy.model_copy(update={"apps": hydrated_apps})


def scan_and_enforce_processes(
    policy: PolicyBundleSchema,
    *,
    enforce_strict: bool,
    allow_kill: bool = False,
    locked_categories: set[str] | frozenset[str] | None = None,
    device_locked: bool = False,
    hydrate_local_hashes: bool = True,
    extra_search_dirs: list[Path] | tuple[Path, ...] | None = None,
    process_iter_fn: Callable[[list[str]], Any] | None = None,
) -> ProcessEnforcementReport:
    """
    Inspects running processes using BOTH process name AND computed executable SHA-256 hash.
    Renaming a blocked executable (e.g. `notepad.exe` -> `game.exe`) is still detected via
    binary SHA-256 fingerprint, terminated when `allow_kill=True`, and emits explicit
    non-silent explanation payloads for the Child explanation dialog.
    When `device_locked=True` (quota/schedule/parent lock), all non-study apps are also enforced.
    """
    effective_policy = (
        hydrate_policy_executable_hashes(policy, extra_search_dirs=extra_search_dirs)
        if hydrate_local_hashes
        else policy
    )
    locked_cats = set(locked_categories or set())
    for b in getattr(effective_policy, "categoryBudgets", []) or []:
        if b.locked:
            locked_cats.add(b.category)
    if device_locked:
        locked_cats.update({"Học tập", "Trình duyệt", "Giải trí", "Game"})

    running: list[str] = []
    blocked_detected: list[str] = []
    terminated_pids: list[int] = []
    matched_events: list[dict[str, Any]] = []
    own_pids = {os.getpid()}
    if hasattr(os, "getppid"):
        own_pids.add(os.getppid())

    iterator = process_iter_fn or psutil.process_iter
    try:
        for proc in iterator(["pid", "name", "exe"]):
            info = getattr(proc, "info", {}) or {}
            pid_val = info.get("pid")
            name = (info.get("name") or "").strip()
            exe_path = (info.get("exe") or "").strip() or None
            if not name:
                continue
            running.append(name)
            if pid_val is not None and (int(pid_val) in own_pids or int(pid_val) in (0, 1, 4)):
                continue
            if is_protected_process(name) or is_protected_executable(name):
                continue
            if not enforce_strict:
                continue

            exe_sha = compute_file_sha256(exe_path) if exe_path else None
            match = match_executable_against_rules(
                process_name=name,
                executable_path=exe_path,
                sha256_hex=exe_sha,
                app_rules=list(effective_policy.apps),
                locked_categories=locked_cats,
                device_locked=device_locked,
            )
            if match is None:
                continue

            blocked_detected.append(name)
            was_terminated = False
            if allow_kill:
                try:
                    proc.terminate()
                    try:
                        proc.wait(timeout=0.15)
                    except Exception:
                        pass
                    if hasattr(proc, "is_running") and proc.is_running():
                        proc.kill()
                    was_terminated = True
                    if pid_val is not None:
                        terminated_pids.append(int(pid_val))
                except Exception:
                    pass

            matched_events.append(
                {
                    "appId": match.rule_id,
                    "appName": match.rule_name,
                    "category": match.category,
                    "processName": name,
                    "executablePath": exe_path,
                    "matchedBy": match.matched_by,
                    "matchedSha256": match.matched_sha256,
                    "pid": int(pid_val) if pid_val is not None else None,
                    "reason": match.reason,
                    "durationLabel": match.duration_label,
                    "terminated": was_terminated,
                }
            )
    except Exception:
        pass

    return ProcessEnforcementReport(
        running_executables=sorted(set(running))[:50],
        blocked_detected=blocked_detected,
        terminated_pids=terminated_pids,
        matched_events=matched_events,
    )


def build_agent_ui_projections(
    policy: PolicyBundleSchema,
    *,
    fail_open_active: bool,
    device_locked: bool = False,
) -> tuple[list[AgentAllowedCategorySchema], list[AgentBlockReasonSchema]]:
    """Generates allowedCategories and blockReasons matching ChildAgent.tsx."""
    math_app = next((a for a in policy.apps if a.id == "app-math"), None)
    game_app = next((a for a in policy.apps if a.id == "app-puzzle"), None)
    budgets = {b.category: b for b in getattr(policy, "categoryBudgets", []) or []}

    if fail_open_active:
        allowed = [
            AgentAllowedCategorySchema(
                id="cat-edu",
                name="Phần mềm học tập",
                subtitle="Nới lỏng ngoại tuyến (quá 3 ngày mất kết nối)",
                statusLabel="Đang mở",
                statusTone="open",
                iconType="math",
            ),
            AgentAllowedCategorySchema(
                id="cat-entertainment",
                name="Giải trí",
                subtitle="Tạm nới lỏng kiểm soát ngoại tuyến",
                statusLabel="Đang mở",
                statusTone="open",
                iconType="video",
            ),
            AgentAllowedCategorySchema(
                id="cat-game",
                name="Game",
                subtitle="Đang nới lỏng theo chính sách fail-open",
                statusLabel="Tạm mở",
                statusTone="warning",
                iconType="game",
            ),
        ]
        return allowed, []

    if device_locked:
        allowed = [
            AgentAllowedCategorySchema(
                id="cat-edu",
                name="Phần mềm học tập",
                subtitle="Tạm đóng khi máy đang khóa (trừ cổng *.edu.vn & 111)",
                statusLabel="Đang khóa",
                statusTone="closed",
                iconType="math",
            ),
            AgentAllowedCategorySchema(
                id="cat-entertainment",
                name="Giải trí",
                subtitle="Bị chặn hoàn toàn trong thời gian khóa máy",
                statusLabel="Đang khóa",
                statusTone="closed",
                iconType="video",
            ),
            AgentAllowedCategorySchema(
                id="cat-game",
                name="Game",
                subtitle="Bị chặn hoàn toàn trong thời gian khóa máy",
                statusLabel="Đang khóa",
                statusTone="closed",
                iconType="game",
            ),
        ]
        lock_reasons = [
            AgentBlockReasonSchema(
                kind="app",
                targetName="Toàn bộ ứng dụng người dùng",
                reason="Thiết bị đang ở trạng thái Khóa cứng — mọi ứng dụng (bao gồm trình duyệt, giải trí, game, học tập) bị tạm dừng mở.",
                durationLabel="Đang khóa thiết bị",
                unlockHint="Chỉ giữ ngoại lệ gọi khẩn cấp 111, 112, 113, 114, 115. Con có thể bấm “Xin thêm giờ” gửi bố mẹ.",
            ),
            AgentBlockReasonSchema(
                kind="web",
                targetName="Toàn bộ website (trừ ngoại lệ an toàn)",
                reason="DNS Proxy 127.0.0.1:53 đang chặn mọi tên miền, chỉ cho phép ngoại lệ *.edu.vn, moet.gov.vn, tongdai111.vn.",
                unlockHint="Chờ bố mẹ mở khóa hoặc cộng thêm giờ.",
            ),
        ]
        return allowed, lock_reasons

    edu_budget = budgets.get("Học tập")
    ent_budget = budgets.get("Giải trí")
    game_budget = budgets.get("Game")

    edu_sub = (
        "Không giới hạn thời gian"
        if (edu_budget is None or edu_budget.dailyLimitMinutes is None)
        else f"Đã dùng {edu_budget.usedMinutesToday}/{edu_budget.dailyLimitMinutes} phút"
    )
    edu_open = (math_app is None or math_app.enabled) and not (edu_budget and edu_budget.locked)

    ent_rem = (
        max(0, ent_budget.dailyLimitMinutes - ent_budget.usedMinutesToday)
        if (ent_budget and ent_budget.dailyLimitMinutes is not None)
        else policy.entertainmentRemaining
    )
    ent_locked = bool(ent_budget and ent_budget.locked) and not policy.limitPausedToday

    game_rem = (
        max(0, game_budget.dailyLimitMinutes - game_budget.usedMinutesToday)
        if (game_budget and game_budget.dailyLimitMinutes is not None)
        else None
    )
    game_locked = bool(game_budget and game_budget.locked) and not policy.limitPausedToday

    allowed = [
        AgentAllowedCategorySchema(
            id="cat-edu",
            name="Phần mềm học tập",
            subtitle=edu_sub,
            statusLabel="Không giới hạn"
            if (edu_open and (edu_budget is None or edu_budget.dailyLimitMinutes is None))
            else "Đang mở"
            if edu_open
            else "Đang đóng",
            statusTone="open" if edu_open else "closed",
            iconType="math",
        ),
        AgentAllowedCategorySchema(
            id="cat-entertainment",
            name="Giải trí",
            subtitle=(
                "Tạm dừng giới hạn hôm nay"
                if policy.limitPausedToday
                else "Không giới hạn hôm nay"
                if (ent_budget and ent_budget.dailyLimitMinutes is None)
                else f"Đã dùng {ent_budget.usedMinutesToday}/{ent_budget.dailyLimitMinutes} phút"
                if ent_budget and ent_budget.dailyLimitMinutes is not None
                else f"Còn {ent_rem} phút hôm nay"
            ),
            statusLabel=(
                "Đang mở"
                if policy.limitPausedToday
                else "Hết ngân sách"
                if ent_locked
                else "Sắp hết"
                if ent_rem <= 15
                else "Đang mở"
            ),
            statusTone=(
                "open"
                if policy.limitPausedToday
                else "closed"
                if ent_locked
                else "warning"
                if ent_rem <= 15
                else "open"
            ),
            iconType="video",
        ),
        AgentAllowedCategorySchema(
            id="cat-game",
            name="Game",
            subtitle=(
                f"Đã dùng {game_budget.usedMinutesToday}/{game_budget.dailyLimitMinutes} phút hôm nay"
                if game_budget and game_budget.dailyLimitMinutes is not None
                else (game_app.scheduleText if game_app else "Không giới hạn")
            ),
            statusLabel=(
                "Hết ngân sách"
                if game_locked
                else "Đang đóng"
                if not (game_app and game_app.enabled)
                else f"Còn {game_rem}p"
                if game_rem is not None
                else "Đang mở"
            ),
            statusTone=(
                "closed"
                if (game_locked or not (game_app and game_app.enabled))
                else "warning"
                if (game_rem is not None and game_rem <= 10)
                else "open"
            ),
            iconType="game",
        ),
    ]

    block_reasons: list[AgentBlockReasonSchema] = []
    for b in budgets.values():
        if b.locked and b.dailyLimitMinutes is not None and not policy.limitPausedToday:
            block_reasons.append(
                AgentBlockReasonSchema(
                    kind="app",
                    targetName=f"Nhóm {b.category}",
                    reason=f"Đã hết ngân sách riêng {b.dailyLimitMinutes} phút/ngày cho nhóm {b.category} (các nhóm khác vẫn hoạt động độc lập).",
                    durationLabel="Hết hạn mức nhóm hôm nay",
                    unlockHint="Con vẫn có thể dùng nhóm Học tập hoặc hoàn thành nhiệm vụ để được cộng giờ.",
                )
            )

    for app in policy.apps:
        if not app.enabled and not is_protected_app_rule(app.id, app.name):
            custom_reason = (app.blockReason or "").strip()
            custom_duration = (app.blockDurationLabel or "").strip()
            display_reason = custom_reason or (
                f"Phụ huynh tạm tắt quyền mở ứng dụng này (lịch: {app.scheduleText})."
            )
            block_reasons.append(
                AgentBlockReasonSchema(
                    kind="app",
                    targetName=app.name,
                    reason=display_reason,
                    durationLabel=custom_duration or None,
                    unlockHint="Con có thể bấm “Xin thêm giờ” hoặc xin mở ứng dụng kèm lý do.",
                )
            )
    for cat in policy.webCategories:
        if is_protected_web_category(cat.id, cat.name):
            continue
        custom_web_reason = (cat.reason or "").strip()
        if cat.policy == WebPolicy.BLOCK:
            block_reasons.append(
                AgentBlockReasonSchema(
                    kind="web",
                    targetName=cat.name,
                    reason=custom_web_reason
                    or f"Danh mục web “{cat.name}” đang bị chặn theo thỏa thuận gia đình.",
                )
            )
        elif cat.policy == WebPolicy.LIMIT and custom_web_reason:
            block_reasons.append(
                AgentBlockReasonSchema(
                    kind="web",
                    targetName=f"{cat.name} (Hạn chế)",
                    reason=custom_web_reason,
                )
            )

    return allowed, block_reasons

