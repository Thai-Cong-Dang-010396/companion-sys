from __future__ import annotations

import asyncio
import atexit
import logging
import os
import shutil
import signal
import subprocess
import sys
import threading
from pathlib import Path

_BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

import uvicorn

from ogk_agent.config import AgentSettings, default_agent_data_dir, get_agent_settings
from ogk_agent.dns_proxy import LocalDnsProxyServer
from ogk_agent.local_api import create_agent_local_app
from ogk_agent.local_store import AgentLocalStore, new_idempotency_key
from ogk_agent.log_handler import TailWarningErrorFileHandler
from ogk_agent.process_monitor import (
    discover_installed_and_running_apps,  # noqa: F401
    scan_and_enforce_processes,  # noqa: F401
)
from ogk_agent.sync_worker import AgentSyncWorker, build_dns_policy_from_store
from ogk_agent.system_enforcer import SystemDnsAndDohEnforcer
from ogk_shared.activity_events import extract_second_level_domain
from ogk_shared.schemas import TelemetryEventInput, utc_iso
from ogk_shared.win_asyncio import (
    enable_windows_vt_console,
    install_windows_proactor_exception_filter,
)

logger = logging.getLogger("ogk_agent.service")

FORBIDDEN_STEALTH_FLAGS = frozenset(
    {"--stealth", "--hidden", "--silent-hide", "--no-indicator", "--hide-tray"}
)

_RESTORE_LOCK = threading.Lock()


def _configure_service_logging() -> Path | None:
    log_file: Path | None = None
    handlers: list[logging.Handler] = []
    if sys.stderr is not None:
        handlers.append(logging.StreamHandler())
    try:
        log_dir = default_agent_data_dir() / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / "agent_service.log"
        file_handler = TailWarningErrorFileHandler(
            log_file,
            max_entries=3,
            encoding="utf-8",
        )
        file_handler.setLevel(logging.WARNING)
        handlers.append(file_handler)
    except Exception:
        pass

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )
    return log_file


def _safe_restore_system_dns(
    enforcer: SystemDnsAndDohEnforcer,
    *,
    settings: AgentSettings,
    dns_proxy: LocalDnsProxyServer | None = None,
    reason: str = "shutdown",
) -> dict | None:
    """
    Idempotently restores original OS DNS settings and removes Browser DoH policies
    whenever OS DNS enforcement ran OR a DNS backup file remains on disk.
    """
    with _RESTORE_LOCK:
        sys_status = (
            dns_proxy.system_enforcement_status if dns_proxy is not None else {}
        )
        should_restore = bool(
            settings.system_dns_enforce
            or enforcer.has_backup()
            or sys_status.get("systemDnsEnforced")
            or sys_status.get("dohBrowserPolicyEnforced")
        )
        if not should_restore:
            return None
        try:
            res = enforcer.restore()
            if dns_proxy is not None:
                dns_proxy.system_enforcement_status = {
                    **res,
                    "processKillEnabled": bool(settings.enforce_process_kill),
                    "nativeBlockPopupEnabled": bool(settings.native_block_popup),
                    "blockDohEndpoints": bool(settings.block_doh_endpoints),
                }
            logger.info("Restored original OS DNS & browser DoH policies (%s).", reason)
            return res
        except Exception as exc:
            logger.warning("Failed to restore OS DNS (%s): %s", reason, exc)
            return None


def _apply_system_enforcement(
    enforcer: SystemDnsAndDohEnforcer,
    dns_proxy: LocalDnsProxyServer,
    settings: AgentSettings,
) -> dict:
    sys_status = enforcer.apply(
        dns_port=dns_proxy.bound_port or settings.dns_port,
        dns_proxy_running=dns_proxy.running,
        ipv6_proxy_listening=dns_proxy.ipv6_listening,
    )
    merged = {
        **sys_status,
        "processKillEnabled": bool(settings.enforce_process_kill),
        "nativeBlockPopupEnabled": bool(settings.native_block_popup),
        "blockDohEndpoints": bool(settings.block_doh_endpoints),
    }
    dns_proxy.system_enforcement_status = merged
    return merged


def enforce_anti_stealth_and_privileges(
    settings: AgentSettings,
    *,
    argv: list[str] | None = None,
    indicator_available: bool = True,
) -> None:
    """Anti-abuse & local privilege guard: never allow stealth mode; self-halt if indicator unavailable."""
    args = [a.strip().lower() for a in (argv if argv is not None else sys.argv)]
    for flag in FORBIDDEN_STEALTH_FLAGS:
        if any(a == flag or a.startswith(f"{flag}=") for a in args):
            raise SystemExit(
                f"Từ chối khởi động OGK-Agent: cờ '{flag}' vi phạm chính sách chống lạm dụng (không hỗ trợ chế độ ẩn)."
            )

    if not settings.require_visible_indicator or not indicator_available:
        raise SystemExit(
            "Tự dừng OGK-Agent: không thể hiển thị biểu tượng/chỉ báo công khai cho người dùng."
        )

    data_dir = settings.resolved_db_path.parent
    data_dir.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        try:
            mode = data_dir.stat().st_mode & 0o777
            if mode & 0o022:
                data_dir.chmod(0o700)
        except OSError:
            pass


def _create_dns_proxy(store: AgentLocalStore, settings) -> LocalDnsProxyServer:
    def _on_blocked_domain(event: dict) -> None:
        raw_domain = str(event.get("domain") or event.get("categoryId") or "unknown")
        sld = extract_second_level_domain(raw_domain)
        store.enqueue_event(
            TelemetryEventInput(
                idempotencyKey=new_idempotency_key("dns-blk"),
                eventType="web_blocked",
                occurredAt=str(event.get("timestamp") or utc_iso()),
                subject=sld,
                domainCategory=str(event.get("categoryName") or "Lọc web"),
                details={
                    "categoryId": event.get("categoryId"),
                    "domain": sld,
                    "summary": f"DNS Proxy 127.0.0.1:53 chặn {sld} ({event.get('categoryName')})",
                },
            )
        )

    def _on_domain_query(event: dict) -> None:
        raw_domain = str(event.get("domain") or "unknown")
        sld = extract_second_level_domain(raw_domain)
        store.enqueue_activity_event(
            event_type="domain_query",
            subject=sld,
            duration_sec=0,
            occurred_at=str(event.get("timestamp") or utc_iso()),
        )

    return LocalDnsProxyServer(
        host=settings.resolved_dns_host,
        port=settings.dns_port,
        upstream_host=settings.upstream_dns,
        upstream_port=settings.upstream_dns_port,
        policy_provider=lambda: build_dns_policy_from_store(store, settings),
        on_blocked_domain=_on_blocked_domain,
        on_domain_query=_on_domain_query,
    )


async def _run_agent_runtime() -> None:
    install_windows_proactor_exception_filter()
    settings = get_agent_settings()
    enforce_anti_stealth_and_privileges(settings)
    store = AgentLocalStore(
        settings.resolved_db_path,
        encryption_key=settings.resolved_local_encryption_key(),
    )
    dns_proxy = _create_dns_proxy(store, settings)
    enforcer = SystemDnsAndDohEnforcer(settings.resolved_db_path.parent)
    worker = AgentSyncWorker(
        store, settings, dns_proxy=dns_proxy, enforcer=enforcer
    )
    app = create_agent_local_app(
        settings=settings, store=store, sync_worker=worker, dns_proxy=dns_proxy
    )
    atexit.register(
        _safe_restore_system_dns,
        enforcer,
        settings=settings,
        dns_proxy=dns_proxy,
        reason="atexit",
    )

    if settings.dns_enabled:
        try:
            await dns_proxy.start()
        except Exception as exc:
            logger.warning("Initial DNS proxy start failed (will retry): %s", exc)
        dns_proxy.system_enforcement_status = {
            **enforcer.get_status(),
            "processKillEnabled": bool(settings.enforce_process_kill),
            "nativeBlockPopupEnabled": bool(settings.native_block_popup),
            "blockDohEndpoints": bool(settings.block_doh_endpoints),
        }

    uvicorn_config = uvicorn.Config(
        app,
        host=settings.resolved_host,
        port=settings.port,
        log_level="info",
        log_config=None,
    )
    server = uvicorn.Server(uvicorn_config)

    def _on_signal(_signum, _frame) -> None:
        worker.stop()
        server.should_exit = True
        _safe_restore_system_dns(
            enforcer, settings=settings, dns_proxy=dns_proxy, reason="signal"
        )

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _on_signal)
            except Exception:
                pass

    async def _serve_http() -> None:
        logger.info(
            "Starting OGK-Agent local HTTP API on http://%s:%s",
            settings.resolved_host,
            settings.port,
        )
        try:
            await server.serve()
        except Exception:
            logger.exception("OGK-Agent local HTTP API failed")
            raise
        finally:
            worker.stop()

    try:
        await asyncio.gather(
            _serve_http(),
            worker.run_background_loops(),
        )
    finally:
        worker.stop()
        _safe_restore_system_dns(
            enforcer, settings=settings, dns_proxy=dns_proxy, reason="runtime_finally"
        )
        await dns_proxy.stop()
        store.close()


def run_foreground() -> None:
    enable_windows_vt_console()
    try:
        os.chdir(str(_BACKEND_ROOT))
    except OSError:
        pass
    _configure_service_logging()
    try:
        asyncio.run(_run_agent_runtime())
    except KeyboardInterrupt:
        pass


def run_restore_dns_cli() -> dict:
    settings = get_agent_settings()
    enforcer = SystemDnsAndDohEnforcer(settings.resolved_db_path.parent)
    return enforcer.restore()


def run_uninstall_cli(*, remove_data: bool = False) -> dict:
    """Stops & removes OGKAgentService (Windows) and cleanly restores OS DNS + DoH policies."""
    settings = get_agent_settings()
    service_stopped = False
    service_removed = False
    if sys.platform == "win32":
        for subcmd in ("stop", "remove"):
            try:
                subprocess.run(
                    [sys.executable, "-m", "ogk_agent.windows_service", subcmd],
                    capture_output=True,
                    timeout=15.0,
                )
            except Exception:
                pass
        for task_name in ("OGKAgentServiceTask", "OGKChildUI"):
            try:
                subprocess.run(
                    ["schtasks.exe", "/End", "/TN", task_name],
                    capture_output=True,
                    timeout=10.0,
                )
            except Exception:
                pass
            try:
                subprocess.run(
                    ["schtasks.exe", "/Delete", "/TN", task_name, "/F"],
                    capture_output=True,
                    timeout=10.0,
                )
            except Exception:
                pass
        try:
            subprocess.run(
                ["sc.exe", "stop", "OGKAgentService"],
                capture_output=True,
                timeout=10.0,
            )
            service_stopped = True
        except Exception:
            pass
        try:
            subprocess.run(
                ["sc.exe", "delete", "OGKAgentService"],
                capture_output=True,
                timeout=10.0,
            )
            service_removed = True
        except Exception:
            pass

    enforcer = SystemDnsAndDohEnforcer(settings.resolved_db_path.parent)
    restore_res = enforcer.restore()

    data_removed = False
    if remove_data:
        data_dir = settings.resolved_db_path.parent
        if data_dir.exists():
            shutil.rmtree(data_dir, ignore_errors=True)
            data_removed = True

    return {
        "serviceStopped": service_stopped,
        "serviceRemoved": service_removed,
        "dnsRestore": restore_res,
        "dataRemoved": data_removed,
    }


if sys.platform == "win32":
    import servicemanager  # type: ignore[import-not-found]
    import win32event  # type: ignore[import-not-found]
    import win32service  # type: ignore[import-not-found]
    import win32serviceutil  # type: ignore[import-not-found]

    class OgkAgentWindowsService(win32serviceutil.ServiceFramework):
        _svc_name_ = "OGKAgentService"
        _svc_display_name_ = "Nguoi Ban Dong Hanh (OGK-Agent)"
        _svc_description_ = (
            "Dich vu nen chay duoi quyen SYSTEM bao ve chinh sach thoi gian, "
            "loc ung dung/DNS 127.0.0.1:53 va cung cap API cuc bo cho giao dien Tre."
        )

        def __init__(self, args):
            super().__init__(args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            self._loop: asyncio.AbstractEventLoop | None = None
            self._worker: AgentSyncWorker | None = None
            self._dns_proxy: LocalDnsProxyServer | None = None
            self._enforcer: SystemDnsAndDohEnforcer | None = None
            self._settings: AgentSettings | None = None
            self._uvicorn_server: uvicorn.Server | None = None

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            if self._worker:
                self._worker.stop()
            if self._uvicorn_server:
                self._uvicorn_server.should_exit = True
            if self._enforcer and self._settings:
                _safe_restore_system_dns(
                    self._enforcer,
                    settings=self._settings,
                    dns_proxy=self._dns_proxy,
                    reason="service_stop",
                )
            win32event.SetEvent(self.hWaitStop)

        def SvcDoRun(self) -> None:
            _configure_service_logging()
            try:
                os.chdir(str(_BACKEND_ROOT))
            except OSError:
                pass
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            try:
                self._run_service_loop()
            except Exception as exc:
                logger.exception("OGKAgentService failed in SvcDoRun: %s", exc)
                try:
                    servicemanager.LogErrorMsg(
                        f"OGKAgentService failed in SvcDoRun: {exc!r}"
                    )
                except Exception:
                    pass
                raise

        def _run_service_loop(self) -> None:
            _configure_service_logging()
            try:
                os.chdir(str(_BACKEND_ROOT))
            except OSError:
                pass
            settings = get_agent_settings()
            self._settings = settings
            logger.info(
                "Starting OGKAgentService (host=%s, port=%s, server=%s, tokenConfigured=%s)",
                settings.resolved_host,
                settings.port,
                settings.server_url,
                bool(settings.local_token.strip()),
            )
            enforce_anti_stealth_and_privileges(settings)
            store = AgentLocalStore(
                settings.resolved_db_path,
                encryption_key=settings.resolved_local_encryption_key(),
            )
            self._dns_proxy = _create_dns_proxy(store, settings)
            self._enforcer = SystemDnsAndDohEnforcer(settings.resolved_db_path.parent)
            self._worker = AgentSyncWorker(
                store,
                settings,
                dns_proxy=self._dns_proxy,
                enforcer=self._enforcer,
            )
            app = create_agent_local_app(
                settings=settings,
                store=store,
                sync_worker=self._worker,
                dns_proxy=self._dns_proxy,
            )
            config = uvicorn.Config(
                app,
                host=settings.resolved_host,
                port=settings.port,
                log_level="info",
                log_config=None,
            )
            self._uvicorn_server = uvicorn.Server(config)
            self._uvicorn_server.install_signal_handlers = lambda: None  # type: ignore[method-assign]

            async def _serve_service_http() -> None:
                assert self._uvicorn_server is not None
                assert self._worker is not None
                logger.info(
                    "Starting OGKAgentService local HTTP API on http://%s:%s",
                    settings.resolved_host,
                    settings.port,
                )
                try:
                    await self._uvicorn_server.serve()
                except Exception:
                    logger.exception("OGKAgentService local HTTP API failed")
                    raise
                finally:
                    self._worker.stop()

            async def _service_main() -> None:
                assert self._worker is not None
                assert self._enforcer is not None
                if settings.dns_enabled and self._dns_proxy is not None:
                    try:
                        await self._dns_proxy.start()
                    except Exception as exc:
                        logger.warning("Initial DNS proxy start failed (will retry): %s", exc)
                    self._dns_proxy.system_enforcement_status = {
                        **self._enforcer.get_status(),
                        "processKillEnabled": bool(settings.enforce_process_kill),
                        "nativeBlockPopupEnabled": bool(settings.native_block_popup),
                        "blockDohEndpoints": bool(settings.block_doh_endpoints),
                    }
                try:
                    await asyncio.gather(
                        _serve_service_http(),
                        self._worker.run_background_loops(),
                    )
                finally:
                    self._worker.stop()
                    _safe_restore_system_dns(
                        self._enforcer,
                        settings=settings,
                        dns_proxy=self._dns_proxy,
                        reason="service_finally",
                    )
                    if self._dns_proxy is not None:
                        await self._dns_proxy.stop()

            def _runner() -> None:
                self._loop = asyncio.new_event_loop()
                asyncio.set_event_loop(self._loop)
                install_windows_proactor_exception_filter(self._loop)
                try:
                    self._loop.run_until_complete(_service_main())
                except Exception as exc:
                    logger.exception("OGKAgentService runtime crashed: %s", exc)
                    try:
                        servicemanager.LogErrorMsg(
                            f"OGKAgentService runtime crashed: {exc!r}"
                        )
                    except Exception:
                        pass
                finally:
                    if self._worker:
                        self._worker.stop()
                    self._loop.close()
                    store.close()
                    win32event.SetEvent(self.hWaitStop)

            thread = threading.Thread(target=_runner, daemon=True)
            thread.start()
            win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)
            thread.join(timeout=10.0)


def main() -> None:
    cmd = sys.argv[1].strip().lower() if len(sys.argv) > 1 else ""
    if cmd == "run-local":
        run_foreground()
        return
    if cmd == "restore-dns":
        res = run_restore_dns_cli()
        print("Restored OS DNS & Browser DoH:", res)
        return
    if cmd == "uninstall":
        remove_data = "--remove-data" in [a.strip().lower() for a in sys.argv[2:]]
        res = run_uninstall_cli(remove_data=remove_data)
        print("Uninstalled OGK-Agent:", res)
        return

    if sys.platform == "win32":
        import win32serviceutil  # type: ignore[import-not-found]

        if len(sys.argv) == 1:
            import servicemanager  # type: ignore[import-not-found]

            servicemanager.Initialize()
            servicemanager.PrepareToHostSingle(OgkAgentWindowsService)
            servicemanager.StartServiceCtrlDispatcher()
        else:
            win32serviceutil.HandleCommandLine(OgkAgentWindowsService)
    else:
        print(
            "Non-Windows environment detected; starting OGK-Agent in foreground mode (127.0.0.1)."
        )
        run_foreground()


if __name__ == "__main__":
    main()
