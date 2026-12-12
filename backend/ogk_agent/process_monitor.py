from __future__ import annotations

import hashlib
import os
import platform
import plistlib
import re
import shutil
import subprocess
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
    is_browser_executable,
    is_os_or_system_application,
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
    "zenbrowser",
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
    "honkai",
    "pubg",
    "fortnite",
    "bluestacks",
    "nox",
    "ldplayer",
    "gameloop",
    "memu",
    "game",
    "puzzle",
    "garena",
    "unity",
    "tlauncher",
    "curseforge",
    "amongus",
    "brawlhalla",
    "stardew",
    "terraria",
    "ubisoft",
    "eaapp",
    "battle.net",
)
_STUDY_MEETING_TOKENS = (
    "zoom",
    "teams",
    "ms-teams",
    "classin",
    "voov",
    "google meet",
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
)
_VIDEO_TOKENS = (
    "vlc",
    "spotify",
    "potplayer",
    "kmplayer",
    "mpc-hc",
    "mpv",
    "obs",
    "capcut",
    "premiere",
    "davinci",
    "audacity",
    "kodi",
    "itunes",
    "totem",
    "netflix",
    "tiktok",
    "twitch",
    "bilibili",
)
_STUDY_TOKENS = (
    "winword",
    "microsoft word",
    "excel",
    "powerpnt",
    "powerpoint",
    "onenote",
    "libreoffice",
    "soffice",
    "wps",
    "geogebra",
    "anki",
    "scratch",
    "code.exe",
    "visual studio code",
    "vscode",
    "pycharm",
    "intellij",
    "idea64",
    "webstorm",
    "clion",
    "sublime",
    "matlab",
    "octave",
    "rstudio",
    "autocad",
    "blender",
    "figma",
    "canva",
    "notion",
    "obsidian",
    "zotero",
    "mendeley",
    "acrobat",
    "foxit",
    "sumatrapdf",
    "duolingo",
    "quizlet",
    "vioedu",
    "olm",
    "math",
    "study",
    "unikey",
    "evkey",
    "notepad",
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
    if any(tok in hay for tok in _STUDY_MEETING_TOKENS):
        return "Học tập", "chat"
    if any(tok in hay for tok in _STUDY_TOKENS) or any(
        cat in hay for cat in ("education", "office", "science", "development")
    ):
        return "Học tập", "math"
    if any(tok in hay for tok in _CHAT_TOKENS) or "instantmessaging" in hay:
        return "Giải trí", "chat"
    if any(tok in hay for tok in _VIDEO_TOKENS) or "audio" in hay or "video" in hay:
        return "Giải trí", "video"
    return "Khác", "other"


def _is_noisy_executable(
    exe_name: str,
    display_name: str = "",
    exe_path: str | None = None,
    publisher: str = "",
    desktop_categories: str = "",
) -> bool:
    lower = (exe_name or "").strip().lower()
    if not lower:
        return True
    if lower in _NOISY_EXECUTABLES:
        return True
    return is_os_or_system_application(
        exe_name=lower,
        exe_path=exe_path,
        display_name=display_name,
        publisher=publisher,
        desktop_categories=desktop_categories,
    )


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
    exes: list[Path] = []
    try:
        for p in root.iterdir():
            if (
                p.is_file()
                and p.suffix.lower() == ".exe"
                and not _is_noisy_executable(p.name, display_name)
            ):
                exes.append(p)
        if not exes:
            # Depth-2 search for Electron/Squirrel or bin/ subfolders (e.g. app-1.x\Discord.exe)
            for child in root.iterdir():
                if not child.is_dir():
                    continue
                for p in child.iterdir():
                    if (
                        p.is_file()
                        and p.suffix.lower() == ".exe"
                        and not _is_noisy_executable(p.name, display_name)
                    ):
                        exes.append(p)
    except OSError:
        return None
    if not exes:
        return None
    norm_disp = re.sub(r"[^a-z0-9]", "", display_name.lower())
    for p in exes:
        if norm_disp and norm_disp[:5] in re.sub(r"[^a-z0-9]", "", p.stem.lower()):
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
                            if _is_noisy_executable(
                                exe_file.name,
                                display_name,
                                exe_path=str(exe_file),
                                publisher=publisher,
                            ):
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
                            if not exe_file or _is_noisy_executable(
                                exe_file.name, exe_path=str(exe_file)
                            ):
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

    # Scan Windows Start Menu & Desktop .lnk shortcuts (catches Zalo, Chrome, Edge, VS Code, Discord, Roblox, Steam, etc.)
    shortcut_roots: list[Path] = []
    for env_key, sub in (
        ("ProgramData", r"Microsoft\Windows\Start Menu\Programs"),
        ("APPDATA", r"Microsoft\Windows\Start Menu\Programs"),
        ("PUBLIC", "Desktop"),
        ("USERPROFILE", "Desktop"),
    ):
        base_dir = os.environ.get(env_key)
        if base_dir:
            candidate = Path(base_dir) / sub
            if candidate.is_dir():
                shortcut_roots.append(candidate)
    if shortcut_roots:
        try:
            roots_ps = ", ".join(
                "'" + str(p).replace("'", "''") + "'" for p in shortcut_roots
            )
            ps_script = (
                "$ws = New-Object -ComObject WScript.Shell; "
                f"$dirs = @({roots_ps}); "
                "foreach ($d in $dirs) { "
                "  Get-ChildItem -Path $d -Filter '*.lnk' -Recurse -ErrorAction SilentlyContinue | ForEach-Object { "
                "    try { "
                "      $s = $ws.CreateShortcut($_.FullName); "
                "      if ($s.TargetPath -and $s.TargetPath.ToLower().EndsWith('.exe')) { "
                "        Write-Output ($_.BaseName + '|' + $s.TargetPath + '|' + $_.FullName) "
                "      } "
                "    } catch {} "
                "  } "
                "}"
            )
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            sys_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
            ps_candidate = Path(sys_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
            ps_exe = str(ps_candidate) if ps_candidate.is_file() else (shutil.which("powershell.exe") or "powershell")
            res = subprocess.run(
                [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=4.5,
                check=False,
                creationflags=creation_flags,
            )
            if res.returncode == 0 and res.stdout:
                os_shortcut_folders = (
                    "\\windows accessories\\",
                    "\\windows administrative tools\\",
                    "\\windows system\\",
                    "\\windows ease of access\\",
                    "\\windows powershell\\",
                    "\\administrative tools\\",
                    "\\accessibility\\",
                    "\\maintenance\\",
                )
                for line in res.stdout.splitlines():
                    if "|" not in line:
                        continue
                    parts = line.split("|", 2)
                    disp = parts[0].strip()
                    target = parts[1].strip() if len(parts) > 1 else ""
                    lnk_full = (parts[2].strip().lower() if len(parts) > 2 else "").replace("/", "\\")
                    target_path = _clean_windows_exe_spec(target)
                    if not target_path:
                        continue
                    is_notepad_lnk = target_path.name.lower() == "notepad.exe"
                    if (
                        not is_notepad_lnk
                        and lnk_full
                        and any(folder in lnk_full for folder in os_shortcut_folders)
                    ):
                        continue
                    if _is_noisy_executable(
                        target_path.name, disp, exe_path=str(target_path)
                    ):
                        continue
                    discovered.append(
                        {
                            "name": (disp or target_path.stem)[:100],
                            "executableName": target_path.name.lower(),
                            "executablePath": str(target_path),
                            "publisher": "",
                            "version": "",
                            "source": "windows_shortcut",
                            "desktopCategories": "",
                        }
                    )
        except Exception:
            pass

    # Scan per-user %LOCALAPPDATA%\Programs folders (VS Code, Telegram, Zalo, etc.)
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        programs_dir = Path(local_app) / "Programs"
        if programs_dir.is_dir():
            try:
                for app_dir in sorted(programs_dir.iterdir()):
                    if not app_dir.is_dir():
                        continue
                    picked = _pick_exe_from_install_dir(str(app_dir), app_dir.name)
                    if picked and not _is_noisy_executable(
                        picked.name, app_dir.name, exe_path=str(picked)
                    ):
                        discovered.append(
                            {
                                "name": app_dir.name[:100],
                                "executableName": picked.name.lower(),
                                "executablePath": str(picked),
                                "publisher": "",
                                "version": "",
                                "source": "windows_local_programs",
                                "desktopCategories": "",
                            }
                        )
            except OSError:
                pass

    # Explicitly probe built-in Windows Notepad locations (classic System32 + Windows 11 Store Notepad)
    # so Notepad is always discovered on the child's machine even when not currently running.
    sys_root = Path(os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows")
    prog_files = Path(os.environ.get("ProgramFiles") or r"C:\Program Files")
    notepad_candidates: list[Path] = [
        sys_root / "System32" / "notepad.exe",
        sys_root / "notepad.exe",
    ]
    winapps_dir = prog_files / "WindowsApps"
    if winapps_dir.is_dir():
        try:
            for pkg_dir in sorted(winapps_dir.glob("Microsoft.WindowsNotepad_*")):
                cand = pkg_dir / "Notepad" / "Notepad.exe"
                if cand.is_file():
                    notepad_candidates.append(cand)
        except OSError:
            pass
    if local_app:
        alias_notepad = Path(local_app) / "Microsoft" / "WindowsApps" / "notepad.exe"
        if alias_notepad.is_file() and not any(p.is_file() for p in notepad_candidates):
            notepad_candidates.append(alias_notepad)

    seen_notepad_paths: set[str] = set()
    for np_path in notepad_candidates:
        try:
            if not np_path.is_file():
                continue
            resolved_key = str(np_path).lower()
            if resolved_key in seen_notepad_paths:
                continue
            seen_notepad_paths.add(resolved_key)
            discovered.append(
                {
                    "name": "Notepad / Ghi chú",
                    "executableName": "notepad.exe",
                    "executablePath": str(np_path),
                    "publisher": "Microsoft Windows",
                    "version": "",
                    "source": "windows_builtin_notepad",
                    "desktopCategories": "",
                }
            )
        except OSError:
            continue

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
                if not exe_path.is_file() or _is_noisy_executable(
                    exe_path.name, disp_name, exe_path=str(exe_path)
                ):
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
            if not resolved or not resolved.is_file() or _is_noisy_executable(
                resolved.name,
                name,
                exe_path=str(resolved),
                desktop_categories=categories,
            ):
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
    max_apps: int = 80,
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
        if not exe_name or _is_noisy_executable(
            exe_name,
            str(raw.get("name") or ""),
            exe_path=exe_path,
            publisher=str(raw.get("publisher") or ""),
            desktop_categories=str(raw.get("desktopCategories") or ""),
        ):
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
            if raw.get("source") in (
                "windows_registry",
                "windows_shortcut",
                "windows_local_programs",
                "windows_builtin_notepad",
                "linux_desktop",
                "macos_applications",
            ) and existing.get("source") == "running_process":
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
            "extraExecutablePaths": [],
            "extraSha256s": [],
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

    installed_by_name = {
        entry["executableName"]: entry for entry in by_exe_key.values()
    }

    # Merge currently running processes on the child's machine
    iterator = process_iter_fn or psutil.process_iter
    try:
        for proc in iterator(["pid", "name", "exe"]):
            info = getattr(proc, "info", {}) or {}
            pname = str(info.get("name") or "").strip()
            if not pname or _is_noisy_executable(pname):
                continue
            # Avoid indexing Python interpreter running OGK-Agent itself
            if pname.lower().startswith("python") and os.getpid() == info.get("pid"):
                continue

            raw_exe = str(info.get("exe") or "").strip() or None
            if _is_noisy_executable(pname, exe_path=raw_exe):
                continue
            exe_file: Path | None = Path(raw_exe) if raw_exe else None
            if exe_file is not None and not exe_file.is_file():
                exe_file = None
            if exe_file is None:
                # Fallback: match against already-discovered installed app path or standard OS locations
                known = installed_by_name.get(pname.lower())
                if known and known.get("executablePath"):
                    cand = Path(str(known["executablePath"]))
                    if cand.is_file():
                        exe_file = cand
                if exe_file is None:
                    for cand in _candidate_executable_paths(pname, extra_search_dirs):
                        if cand.is_file():
                            exe_file = cand
                            break
            if exe_file is not None and _is_noisy_executable(pname, exe_path=str(exe_file)):
                continue

            stem_base = exe_file.stem if exe_file is not None else Path(pname).stem
            _upsert(
                {
                    "name": stem_base.replace("_", " ").replace("-", " ").title(),
                    "executableName": pname.lower(),
                    "executablePath": str(exe_file) if exe_file is not None else None,
                    "publisher": "",
                    "version": "",
                    "source": "running_process",
                    "desktopCategories": "",
                },
                is_running=True,
            )
    except Exception:
        pass

    # Deduplicate by executableName (prefer running + installed metadata, while retaining
    # additional binary paths & SHA-256 hashes when an OS has multiple variants like Notepad)
    dedup_by_exe: dict[str, dict[str, Any]] = {}
    for entry in by_exe_key.values():
        exe_k = entry["executableName"]
        prev = dedup_by_exe.get(exe_k)
        if prev is None:
            dedup_by_exe[exe_k] = entry
        else:
            all_paths = list(
                dict.fromkeys(
                    p
                    for p in (
                        prev.get("executablePath"),
                        *prev.get("extraExecutablePaths", []),
                        entry.get("executablePath"),
                        *entry.get("extraExecutablePaths", []),
                    )
                    if p
                )
            )
            all_shas = list(
                dict.fromkeys(
                    s
                    for s in (
                        prev.get("sha256"),
                        *prev.get("extraSha256s", []),
                        entry.get("sha256"),
                        *entry.get("extraSha256s", []),
                    )
                    if s
                )
            )
            prefer_installed = entry["source"] in (
                "windows_registry",
                "windows_shortcut",
                "windows_builtin_notepad",
            ) and prev["source"] not in (
                "windows_registry",
                "windows_shortcut",
                "windows_builtin_notepad",
            )
            prefer_running = bool(entry["running"]) and not bool(prev["running"])
            winner = dict(entry if (prefer_installed or prefer_running) else prev)
            winner["running"] = bool(prev["running"] or entry["running"])
            if prefer_installed:
                winner["name"] = entry["name"]
            elif prev["source"] in (
                "windows_registry",
                "windows_shortcut",
                "windows_builtin_notepad",
            ):
                winner["name"] = prev["name"]
                winner["source"] = prev["source"]
            if not winner.get("sha256") and all_shas:
                winner["sha256"] = all_shas[0]
            if not winner.get("executablePath") and all_paths:
                winner["executablePath"] = all_paths[0]
            winner["extraExecutablePaths"] = [
                p for p in all_paths if p != winner.get("executablePath")
            ]
            winner["extraSha256s"] = [
                s for s in all_shas if s != winner.get("sha256")
            ]
            dedup_by_exe[exe_k] = winner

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

    for priority in ("Game", "Giải trí", "Trình duyệt", "Học tập", "Khác"):
        if priority in matched_categories:
            return priority  # type: ignore[return-value]
    return None


@dataclass
class ProcessEnforcementReport:
    running_executables: list[str]
    blocked_detected: list[str]
    terminated_pids: list[int]
    matched_events: list[dict[str, Any]] = field(default_factory=list)


_NATIVE_DIALOG_LOCK = threading.Lock()


def show_native_block_dialog(
    *,
    app_name: str,
    process_name: str,
    reason: str,
    matched_by: str,
    matched_sha256: str | None = None,
    duration_label: str | None = None,
) -> bool:
    """
    Non-silent OS notification dialog when a blocked process is terminated on Windows/macOS/Linux.
    Runs asynchronously on a daemon thread so process monitoring never blocks, and guarantees
    at most ONE native OS dialog is open at a time so multiple popups never stack on screen.
    """
    if not _NATIVE_DIALOG_LOCK.acquire(blocking=False):
        return False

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

                # MB_OK (0x0) | MB_ICONINFORMATION (0x40) | MB_TOPMOST (0x40000) | MB_SETFOREGROUND (0x10000)
                ctypes.windll.user32.MessageBoxW(None, body, title, 0x00050040)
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
        finally:
            _NATIVE_DIALOG_LOCK.release()

    try:
        threading.Thread(target=_display, daemon=True).start()
        return True
    except Exception:
        _NATIVE_DIALOG_LOCK.release()
        return False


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
        if clean.lower() == "notepad.exe":
            winapps_dir = Path(prog_files) / "WindowsApps"
            if winapps_dir.is_dir():
                try:
                    for pkg_dir in sorted(winapps_dir.glob("Microsoft.WindowsNotepad_*")):
                        notepad_sub = pkg_dir / "Notepad"
                        if notepad_sub.is_dir():
                            search_dirs.append(notepad_sub)
                except OSError:
                    pass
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


_LOCAL_UI_PORTS: frozenset[int] = frozenset({3000, 5173, 17890})
_LOOPBACK_ADDRS: frozenset[str] = frozenset({"127.0.0.1", "::1", "::ffff:127.0.0.1"})


def _detect_local_ui_browser_names(procs: list[Any]) -> set[str]:
    """
    Identifies browser executable names (e.g. chrome.exe, msedge.exe, firefox.exe)
    that are currently hosting the local OGK UI (localhost:3000 / 127.0.0.1:17890),
    so OGK-Agent NEVER kills the browser tab where the Child lock screen or Parent UI runs.
    """
    protected: set[str] = set()
    for proc in procs:
        info = getattr(proc, "info", {}) or {}
        name = (info.get("name") or "").strip().lower()
        if not name or not is_browser_executable(name):
            continue

        matched_local_ui = False
        cmdline = info.get("cmdline")
        if isinstance(cmdline, (list, tuple)):
            joined = " ".join(str(part) for part in cmdline).lower()
            if any(
                token in joined
                for token in (
                    "localhost:3000",
                    "127.0.0.1:3000",
                    "localhost:5173",
                    "127.0.0.1:5173",
                    "127.0.0.1:17890",
                    "localhost:17890",
                )
            ):
                matched_local_ui = True

        if not matched_local_ui:
            conn_fn = getattr(proc, "net_connections", None) or getattr(proc, "connections", None)
            if callable(conn_fn):
                try:
                    for conn in conn_fn(kind="inet") or ():
                        for addr in (getattr(conn, "raddr", None), getattr(conn, "laddr", None)):
                            if not addr:
                                continue
                            ip = getattr(addr, "ip", None)
                            port = getattr(addr, "port", None)
                            if ip is None and isinstance(addr, (tuple, list)) and len(addr) >= 2:
                                ip, port = addr[0], addr[1]
                            if str(ip or "").strip().lower() in _LOOPBACK_ADDRS and int(port or 0) in _LOCAL_UI_PORTS:
                                matched_local_ui = True
                                break
                        if matched_local_ui:
                            break
                except Exception:
                    pass

        if matched_local_ui:
            protected.add(name)
            protected.add(name.removesuffix(".exe"))
    return protected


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
    When `device_locked=True` (quota/schedule/parent lock), non-browser user apps are enforced
    while browsers serving `http://localhost:3000` remain open so the child sees the lock UI.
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
        locked_cats.update({"Học tập", "Trình duyệt", "Giải trí", "Game", "Khác"})

    running: list[str] = []
    blocked_detected: list[str] = []
    terminated_pids: list[int] = []
    matched_events: list[dict[str, Any]] = []
    own_pids = {os.getpid()}
    if hasattr(os, "getppid"):
        own_pids.add(os.getppid())

    iterator = process_iter_fn or psutil.process_iter
    try:
        try:
            procs = list(iterator(["pid", "name", "exe", "cmdline"]))
        except Exception:
            procs = list(iterator(["pid", "name", "exe"]))

        protected_ui_browsers = _detect_local_ui_browser_names(procs)

        for proc in procs:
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
                protected_browser_names=protected_ui_browsers,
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
                targetName="Các ứng dụng người dùng",
                reason="Thiết bị đang ở trạng thái Khóa — mọi ứng dụng giải trí, trò chơi, phần mềm cá nhân đều bị tạm đóng (trình duyệt chỉ giữ quyền truy cập localhost:3000 để xem trạng thái & Xin thêm giờ).",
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

