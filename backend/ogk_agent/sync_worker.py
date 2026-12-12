from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from typing import Any

import httpx

from ogk_agent.config import AgentSettings
from ogk_agent.dns_proxy import DnsPolicyConfig, LocalDnsProxyServer
from ogk_agent.grace_policy import evaluate_offline_grace
from ogk_agent.local_store import AgentLocalStore, new_idempotency_key
from ogk_agent.process_monitor import (
    compute_device_fingerprint,
    detect_active_category,
    discover_installed_and_running_apps,
    get_os_idle_seconds,
    scan_and_enforce_processes,
    show_native_block_dialog,
)
from ogk_agent.system_enforcer import (
    SystemDnsAndDohEnforcer,
    flush_os_dns_cache,
)
from ogk_shared.crypto_utils import (
    CertificatePinningError,
    verify_cert_pin,
    verify_policy_payload,
)
from ogk_shared.domain_catalog import (
    LEGACY_WEB_CATEGORY_MAP,
    extract_domain_override_maps,
)
from ogk_shared.schemas import (
    AgentReportSyncSchema,
    AgentServiceStatus,
    BatchSyncRequest,
    BatchSyncResponse,
    BlockedProcessPopupSchema,
    DiscoveredAppSchema,
    DnsProxyStatsSchema,
    EnrollmentPairRequest,
    EnrollmentPairResponse,
    HeartbeatRequest,
    HeartbeatResponse,
    PolicyBundleSchema,
    RemoteCommandNoticeSchema,
    TelemetryEventInput,
    TokenRefreshRequest,
    TokenRefreshResponse,
    is_schedule_slot_allowed,
    utc_iso,
    utc_now,
)

logger = logging.getLogger("ogk_agent.sync")


def build_dns_policy_from_store(
    store: AgentLocalStore, settings: AgentSettings
) -> DnsPolicyConfig:
    policy = store.get_policy()
    cat_policies: dict[str, str] = {}
    for wc in policy.webCategories:
        canonical = LEGACY_WEB_CATEGORY_MAP.get(wc.id, wc.id)
        cat_policies[canonical] = wc.policy.value
    budgets = {b.category: b for b in getattr(policy, "categoryBudgets", []) or []}
    game_budget = budgets.get("Game")
    state = store.get_state_row()
    is_paused = bool(policy.limitPausedToday) or bool(state.get("grace_expired"))
    game_budget_locked = bool(
        game_budget and game_budget.locked and not is_paused
    )
    locked_by_parent = bool(state.get("locked_by_parent"))
    quota_locked = bool(state.get("quota_locked")) and not is_paused
    schedule_locked = bool(state.get("schedule_locked")) and not is_paused
    device_locked = locked_by_parent or quota_locked or schedule_locked
    lock_reason = (
        "Phụ huynh đã khóa máy"
        if locked_by_parent
        else "Ngoài khung giờ lịch tuần 7×48"
        if schedule_locked
        else "Hết hạn mức sử dụng hôm nay"
        if quota_locked
        else ""
    )
    overrides_raw = [
        o.model_dump() for o in (getattr(policy, "domainCatalogOverrides", []) or [])
    ]
    domain_cat_overrides, excluded_domains = extract_domain_override_maps(
        overrides_raw
    )
    return DnsPolicyConfig(
        age_tier=policy.ageTier.value,
        safe_search_enabled=bool(policy.safeSearchEnabled),
        block_doh=bool(settings.block_doh_endpoints),
        game_budget_locked=game_budget_locked,
        device_locked=device_locked,
        device_lock_reason=lock_reason,
        category_policies=cat_policies,
        domain_category_overrides=domain_cat_overrides,
        excluded_catalog_domains=excluded_domains,
        block_mode=(
            settings.dns_block_mode
            if settings.dns_block_mode in ("nxdomain", "sinkhole")
            else "nxdomain"
        ),
    )


class AgentSyncWorker:
    """
    Coordinates OGK-Agent lifecycle with OGK-Server:
    - Enrollment (8-char code + device_fingerprint) & refresh_token rotation
    - 60-second heartbeat & policy_version mismatch sync (GET /policy -> SQLite cache)
    - Offline batch telemetry upload with idempotency_key
    - Real-time emergency command WebSocket (< 5s latency + ACK)
    """

    def __init__(
        self,
        store: AgentLocalStore,
        settings: AgentSettings,
        http_client: httpx.AsyncClient | None = None,
        dns_proxy: LocalDnsProxyServer | None = None,
        enforcer: SystemDnsAndDohEnforcer | None = None,
    ) -> None:
        self.store = store
        self.settings = settings
        self._external_client = http_client
        self.dns_proxy = dns_proxy
        self._enforcer = enforcer
        self._stop_requested = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._wake_event: asyncio.Event | None = None
        self._last_dialog_shown: dict[tuple[str, str], float] = {}
        self._last_any_dialog_mono: float = -1e9
        self._seen_blocked_pids: set[tuple[str, int]] = set()
        self._enforce_lock: asyncio.Lock | None = None
        self._policy_pull_lock: asyncio.Lock | None = None
        self._post_policy_task: asyncio.Task[Any] | None = None
        self._post_policy_pending: bool = False
        self._cached_discovered_apps: list[dict[str, Any]] = []
        self._last_discovery_mono: float = -1e9
        self._force_rescan_next: bool = False
        self._applied_cmd_ids: list[str] = []
        self._last_system_enforce_mono: float = -1e9

    def _get_policy_pull_lock(self) -> asyncio.Lock:
        if self._policy_pull_lock is None:
            self._policy_pull_lock = asyncio.Lock()
        return self._policy_pull_lock

    def _schedule_post_policy_sync(self) -> None:
        self._post_policy_pending = True
        if self._post_policy_task is not None and not self._post_policy_task.done():
            return

        async def _runner() -> None:
            while self._post_policy_pending and not self._stop_requested.is_set():
                self._post_policy_pending = False
                try:
                    grace = evaluate_offline_grace(self.store, self.settings)
                    await self._enforce_processes_once(grace.enforce_strict_controls)
                except Exception:
                    logger.debug("Immediate enforcement after policy:updated failed", exc_info=True)
                try:
                    await self.send_heartbeat_once()
                except Exception:
                    logger.debug("Immediate heartbeat after policy:updated failed", exc_info=True)
                self._wake_loops()

        try:
            loop = asyncio.get_running_loop()
            self._post_policy_task = loop.create_task(_runner())
        except RuntimeError:
            pass

    @staticmethod
    def _dns_policy_signature(policy: PolicyBundleSchema) -> tuple[Any, ...]:
        cats = tuple(
            sorted(
                (LEGACY_WEB_CATEGORY_MAP.get(wc.id, wc.id), wc.policy.value)
                for wc in (policy.webCategories or [])
            )
        )
        overrides = tuple(
            sorted(
                (str(o.domain).strip().lower(), o.categoryId, bool(o.deleted))
                for o in (getattr(policy, "domainCatalogOverrides", []) or [])
            )
        )
        game_budget_locked = any(
            b.category == "Game" and bool(b.locked)
            for b in (getattr(policy, "categoryBudgets", []) or [])
        )
        schedule_locked_now = (
            not bool(is_schedule_slot_allowed(policy.scheduleMatrix))
        ) and not bool(policy.limitPausedToday)
        return (
            policy.ageTier.value,
            bool(policy.safeSearchEnabled),
            bool(policy.lockedByParent),
            bool(policy.limitPausedToday),
            bool(policy.quotaLocked),
            bool(game_budget_locked),
            schedule_locked_now,
            cats,
            overrides,
        )

    def _schedule_flush_dns_cache(self) -> None:
        if self._loop is not None:
            try:
                self._loop.call_soon_threadsafe(
                    lambda: asyncio.create_task(asyncio.to_thread(flush_os_dns_cache))
                )
                return
            except RuntimeError:
                pass
        threading.Thread(target=flush_os_dns_cache, daemon=True).start()

    async def _ensure_dns_enforcement_once(self) -> None:
        if self.dns_proxy is None or not self.settings.dns_enabled:
            return
        if not self.dns_proxy.running:
            try:
                await self.dns_proxy.start()
            except Exception:
                return
        if not self.dns_proxy.running or not self.settings.system_dns_enforce or self._enforcer is None:
            return
        now_mono = time.monotonic()
        curr_status = self._enforcer.get_status()
        if curr_status.get("systemDnsEnforced") and (now_mono - self._last_system_enforce_mono < 60.0):
            return
        try:
            res = await asyncio.to_thread(
                self._enforcer.apply,
                dns_port=self.dns_proxy.bound_port or self.settings.dns_port,
                dns_proxy_running=self.dns_proxy.running,
                ipv6_proxy_listening=self.dns_proxy.ipv6_listening,
            )
            self._last_system_enforce_mono = time.monotonic()
            self.dns_proxy.system_enforcement_status = {
                **res,
                "processKillEnabled": bool(self.settings.enforce_process_kill),
                "nativeBlockPopupEnabled": bool(self.settings.native_block_popup),
                "blockDohEndpoints": bool(self.settings.block_doh_endpoints),
            }
        except Exception:
            logger.debug("Periodic DNS/DoH enforcement check failed", exc_info=True)

    async def refresh_discovered_apps(self, *, force: bool = False) -> list[dict[str, Any]]:
        now_mono = time.monotonic()
        if (
            force
            or not self._cached_discovered_apps
            or (now_mono - self._last_discovery_mono >= 45.0)
        ):
            discovered = await asyncio.to_thread(discover_installed_and_running_apps)
            self._cached_discovered_apps = discovered
            self._last_discovery_mono = time.monotonic()
            if discovered:
                self.store.merge_discovered_apps(discovered)
        return list(self._cached_discovered_apps)

    def _ensure_loop_events(self) -> tuple[asyncio.Event, asyncio.Event]:
        loop = asyncio.get_running_loop()
        if self._loop is not loop or self._stop_event is None or self._wake_event is None:
            self._loop = loop
            self._stop_event = asyncio.Event()
            self._wake_event = asyncio.Event()
            if self._stop_requested.is_set():
                self._stop_event.set()
        return self._stop_event, self._wake_event

    def _wake_loops(self) -> None:
        if self._loop is not None and self._wake_event is not None:
            try:
                self._loop.call_soon_threadsafe(self._wake_event.set)
            except RuntimeError:
                pass

    async def _wait_interruptible(self, timeout: float) -> None:
        stop_ev, wake_ev = self._ensure_loop_events()
        if self._stop_requested.is_set() or stop_ev.is_set():
            return
        wake_ev.clear()
        stop_task = asyncio.create_task(stop_ev.wait())
        wake_task = asyncio.create_task(wake_ev.wait())
        try:
            await asyncio.wait(
                {stop_task, wake_task},
                timeout=max(0.05, timeout),
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            for task in (stop_task, wake_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(stop_task, wake_task, return_exceptions=True)

    def _client_cm(self) -> httpx.AsyncClient:
        if self._external_client is not None:
            return self._external_client
        return httpx.AsyncClient(
            base_url=self.settings.server_url.rstrip("/"),
            timeout=10.0,
            verify=self.settings.httpx_verify,
        )

    def _auth_headers(self) -> dict[str, str]:
        token = str(self.store.get_state_row().get("access_token") or "")
        return {"Authorization": f"Bearer {token}"} if token else {}

    async def enroll_with_code(
        self,
        code: str,
        *,
        device_name: str | None = None,
        os_version: str = "Windows 11",
    ) -> EnrollmentPairResponse:
        if self._external_client is None:
            self.settings.verify_server_pin_if_configured()
        fingerprint = compute_device_fingerprint()
        payload = EnrollmentPairRequest(
            code=code.strip().upper(),
            deviceFingerprint=fingerprint,
            deviceName=device_name,
            osVersion=os_version,
        )

        owns_client = self._external_client is None
        client = self._client_cm()
        try:
            resp = await client.post(
                "/api/v1/enrollment/pair", json=payload.model_dump()
            )
            resp.raise_for_status()
            paired = EnrollmentPairResponse.model_validate(resp.json())
            self.store.save_credentials(
                device_id=paired.deviceId,
                device_fingerprint=fingerprint,
                access_token=paired.accessToken,
                refresh_token=paired.refreshToken,
                policy_version=paired.policyVersion,
                child_id=paired.childId,
                policy_hmac_key=paired.policyHmacKey,
            )
            try:
                await self.pull_policy(client=client)
                await self.refresh_discovered_apps(force=True)
                await self.send_heartbeat_once()
                await self.flush_buffered_events(client=client)
                await self.flush_unsynced_requests(client=client)
                await self.flush_pending_consent(client=client)
                await self.pull_reports(client=client)
            except httpx.HTTPError as exc:
                logger.warning("Post-enrollment sync warning: %s", exc)
            self._wake_loops()
            return paired
        finally:
            if owns_client:
                await client.aclose()

    async def refresh_tokens(
        self, *, client: httpx.AsyncClient | None = None
    ) -> bool:
        state = self.store.get_state_row()
        refresh_token = str(state.get("refresh_token") or "")
        device_id = str(state.get("device_id") or "")
        if not refresh_token or not device_id:
            return False

        if client is None and self._external_client is None:
            self.settings.verify_server_pin_if_configured()

        owns_client = client is None and self._external_client is None
        active_client = client or self._client_cm()
        try:
            resp = await active_client.post(
                "/api/v1/enrollment/refresh",
                json=TokenRefreshRequest(
                    deviceId=device_id, refreshToken=refresh_token
                ).model_dump(),
            )
            if resp.status_code in (401, 403, 404):
                logger.warning(
                    "Refresh token rejected by server (HTTP %s); clearing stale pairing credentials so device can re-pair.",
                    resp.status_code,
                )
                self.store.clear_credentials()
                return False
            if resp.status_code != 200:
                return False
            refreshed = TokenRefreshResponse.model_validate(resp.json())
            self.store.save_credentials(
                device_id=device_id,
                device_fingerprint=str(state.get("device_fingerprint_hash") or state.get("device_fingerprint") or ""),
                access_token=refreshed.accessToken,
                refresh_token=refreshed.refreshToken,
                child_id=str(state.get("child_id") or ""),
                policy_hmac_key=refreshed.policyHmacKey,
            )
            return True
        finally:
            if owns_client:
                await active_client.aclose()

    async def pull_policy(
        self, *, client: httpx.AsyncClient | None = None
    ) -> PolicyBundleSchema:
        async with self._get_policy_pull_lock():
            if client is None and self._external_client is None:
                self.settings.verify_server_pin_if_configured()
            owns_client = client is None and self._external_client is None
            active_client = client or self._client_cm()
            try:
                resp = await active_client.get(
                    "/api/v1/agent-sync/policy", headers=self._auth_headers()
                )
                if resp.status_code == 401 and await self.refresh_tokens(client=active_client):
                    resp = await active_client.get(
                        "/api/v1/agent-sync/policy", headers=self._auth_headers()
                    )
                resp.raise_for_status()
                bundle = PolicyBundleSchema.model_validate(resp.json())
                state = self.store.get_state_row()
                hmac_key = str(state.get("policy_hmac_key") or "")
                if hmac_key:
                    is_valid = verify_policy_payload(
                        bundle.model_dump(), bundle.policySignature, hmac_key
                    )
                    if not is_valid:
                        self.store.record_signature_failure(
                            "Chữ ký toàn vẹn HMAC-SHA256 của gói chính sách không hợp lệ. Agent giữ nguyên chính sách an toàn trước đó."
                        )
                        logger.warning(
                            "Rejected tampered policy bundle (version=%s, device=%s)",
                            bundle.policyVersion,
                            bundle.deviceId,
                        )
                        raise ValueError(
                            "Invalid HMAC-SHA256 policy signature; tampered policy rejected."
                        )
                prev_sig = self._dns_policy_signature(self.store.get_policy())
                self.store.save_policy(bundle, signature_valid=True)
                if self._dns_policy_signature(bundle) != prev_sig:
                    await asyncio.to_thread(flush_os_dns_cache)
                return bundle
            finally:
                if owns_client:
                    await active_client.aclose()

    async def pull_reports(
        self, *, client: httpx.AsyncClient | None = None
    ) -> AgentReportSyncSchema | None:
        state = self.store.get_state_row()
        if not state.get("access_token"):
            return None
        owns_client = client is None and self._external_client is None
        active_client = client or self._client_cm()
        try:
            resp = await active_client.get(
                "/api/v1/agent-sync/reports", headers=self._auth_headers()
            )
            if resp.status_code == 401 and await self.refresh_tokens(client=active_client):
                resp = await active_client.get(
                    "/api/v1/agent-sync/reports", headers=self._auth_headers()
                )
            if resp.status_code != 200:
                return None
            parsed = AgentReportSyncSchema.model_validate(resp.json())
            self.store.save_report_sync(parsed)
            return parsed
        finally:
            if owns_client:
                await active_client.aclose()

    async def flush_pending_consent(
        self, *, client: httpx.AsyncClient | None = None
    ) -> bool:
        state = self.store.get_state_row()
        if not state.get("pending_consent_ack") or not state.get("access_token"):
            return False
        owns_client = client is None and self._external_client is None
        active_client = client or self._client_cm()
        try:
            resp = await active_client.post(
                "/api/v1/agent-sync/consent",
                headers=self._auth_headers(),
                json={"policyVersion": int(state.get("policy_version") or 1)},
            )
            if resp.status_code == 401 and await self.refresh_tokens(client=active_client):
                resp = await active_client.post(
                    "/api/v1/agent-sync/consent",
                    headers=self._auth_headers(),
                    json={"policyVersion": int(state.get("policy_version") or 1)},
                )
            if resp.status_code == 200:
                parsed = AgentReportSyncSchema.model_validate(resp.json())
                self.store.mark_consent_synced(parsed)
                return True
            return False
        finally:
            if owns_client:
                await active_client.aclose()

    def apply_emergency_command(self, cmd: dict[str, Any]) -> None:
        cmd_id = str(cmd.get("id") or f"cmd-{new_idempotency_key('cmd')}")
        cmd_type = str(cmd.get("type") or "")
        title = str(cmd.get("title") or cmd_type)
        message = str(cmd.get("message") or "")
        sent_at = str(cmd.get("sentAt") or "")
        payload = cmd.get("payload") if isinstance(cmd.get("payload"), dict) else {}
        cmd_policy_ver = payload.get("policyVersion") or cmd.get("policyVersion")

        already_applied = cmd_id in self._applied_cmd_ids
        if not already_applied:
            self._applied_cmd_ids.append(cmd_id)
            if len(self._applied_cmd_ids) > 100:
                self._applied_cmd_ids = self._applied_cmd_ids[-100:]

        state = self.store.get_state_row()
        local_policy_ver = int(state.get("policy_version") or 0)
        already_synced_via_pull = (
            cmd_policy_ver is not None and int(cmd_policy_ver) <= local_policy_ver
        )

        if not already_applied:
            if cmd_type == "lock_now":
                self.store.set_locked_by_parent(True)
                self._schedule_flush_dns_cache()
                self._wake_loops()
            elif cmd_type == "unlock":
                self.store.set_locked_by_parent(False)
                if payload.get("limitPausedToday") is True:
                    self.store.set_limit_paused_today(True)
                self._schedule_flush_dns_cache()
                self._wake_loops()
            elif cmd_type == "add_minutes_15":
                if not already_synced_via_pull:
                    self.store.add_bonus_minutes(15)
                self._wake_loops()
            elif cmd_type == "pause_today":
                self.store.set_limit_paused_today(True)
                self._schedule_flush_dns_cache()
                self._wake_loops()
            elif cmd_type == "resume_today":
                self.store.set_limit_paused_today(False)
                self._schedule_flush_dns_cache()
                self._wake_loops()
            elif cmd_type == "wipe_child_data":
                self.store.wipe_child_data()
            elif cmd_type == "rescan_apps":
                self._force_rescan_next = True
                self._wake_loops()

        if cmd_type in (
            "break_15",
            "pause_today",
            "resume_today",
            "lock_now",
            "unlock",
            "add_minutes_15",
        ):
            self.store.set_active_notice(
                RemoteCommandNoticeSchema(
                    id=cmd_id,
                    type=cmd_type,  # type: ignore[arg-type]
                    title=title,
                    message=message,
                    sentAt=sent_at or utc_iso()[11:16],
                )
            )

    async def flush_buffered_events(
        self, *, client: httpx.AsyncClient | None = None
    ) -> BatchSyncResponse | None:
        events = self.store.get_unsynced_events(limit=100)
        activity_rows = self.store.get_unsynced_activity_events(limit=100)
        if not events and not activity_rows:
            return None

        state = self.store.get_state_row()
        device_id = str(state["device_id"])
        batch = BatchSyncRequest(
            deviceId=device_id,
            events=events,
            activityEvents=[item for _, item in activity_rows],
        )

        owns_client = client is None and self._external_client is None
        active_client = client or self._client_cm()
        try:
            resp = await active_client.post(
                "/api/v1/agent-sync/events/batch",
                headers=self._auth_headers(),
                json=batch.model_dump(),
            )
            if resp.status_code == 401 and await self.refresh_tokens(client=active_client):
                resp = await active_client.post(
                    "/api/v1/agent-sync/events/batch",
                    headers=self._auth_headers(),
                    json=batch.model_dump(),
                )
            resp.raise_for_status()
            parsed = BatchSyncResponse.model_validate(resp.json())
            synced_keys = [*parsed.acceptedKeys, *parsed.duplicateKeys]
            self.store.mark_events_synced(synced_keys)
            if activity_rows:
                self.store.mark_activity_events_synced([k for k, _ in activity_rows])
            return parsed
        finally:
            if owns_client:
                await active_client.aclose()

    async def flush_unsynced_requests(
        self, *, client: httpx.AsyncClient | None = None
    ) -> int:
        pending_reqs = self.store.list_unsynced_requests()
        if not pending_reqs:
            return 0

        owns_client = client is None and self._external_client is None
        active_client = client or self._client_cm()
        synced_count = 0
        try:
            for req in pending_reqs:
                resp = await active_client.post(
                    "/api/v1/agent-sync/requests",
                    headers=self._auth_headers(),
                    json={
                        "type": req.type,
                        "title": req.title,
                        "reason": req.reason,
                        "minutesDelta": req.minutesDelta,
                    },
                )
                if resp.status_code in (200, 201):
                    self.store.mark_request_synced(req.id)
                    synced_count += 1
            return synced_count
        finally:
            if owns_client:
                await active_client.aclose()

    async def send_heartbeat_once(self) -> HeartbeatResponse | None:
        grace = evaluate_offline_grace(self.store, self.settings)
        policy = self.store.get_policy()
        state = self.store.get_state_row()

        if not state.get("access_token"):
            return None

        proc_report = await self._enforce_processes_once(grace.enforce_strict_controls)
        force_rescan = self._force_rescan_next
        self._force_rescan_next = False
        discovered = await self.refresh_discovered_apps(force=force_rescan)
        running_set = {e.lower() for e in proc_report.running_executables}
        discovered_payload = [
            DiscoveredAppSchema(
                appId=str(item["appId"]),
                name=str(item["name"]),
                executableName=str(item["executableName"]),
                executablePath=item.get("executablePath"),
                sha256=item.get("sha256"),
                extraExecutablePaths=[
                    str(p) for p in (item.get("extraExecutablePaths") or []) if p
                ],
                extraSha256s=[
                    str(s).lower() for s in (item.get("extraSha256s") or []) if s
                ],
                category=item.get("category") or "Khác",
                iconType=item.get("iconType") or "other",
                publisher=str(item.get("publisher") or ""),
                version=str(item.get("version") or ""),
                running=bool(item.get("running"))
                or str(item.get("executableName") or "").lower() in running_set,
                source="os_discovery",
            )
            for item in discovered
        ]

        is_quota_locked = bool(state.get("quota_locked"))
        is_schedule_locked = bool(state.get("schedule_locked"))
        grace_rem = int(state.get("grace_remaining_seconds") or 0)
        warn_lvl = state.get("active_warning_level")
        is_idle = bool(state.get("is_idle_paused"))
        tamper_cnt = int(state.get("clock_tamper_count") or 0)
        tamper_msg = state.get("last_tamper_message")
        try:
            cat_usage_sec = json.loads(state.get("category_seconds_json") or "{}")
        except Exception:
            cat_usage_sec = {}

        status_enum = (
            AgentServiceStatus.LOCKED
            if (bool(state["locked_by_parent"]) or is_quota_locked or is_schedule_locked)
            else AgentServiceStatus.PAUSED
            if (policy.limitPausedToday or grace.fail_open_active or is_idle)
            else AgentServiceStatus.RUNNING
        )

        dns_stats_payload: DnsProxyStatsSchema | None = None
        if self.dns_proxy is not None:
            try:
                raw_dns_stats = self.dns_proxy.get_stats()
                if self._enforcer is not None:
                    live_enf = self._enforcer.get_status()
                    merged_enf = dict(raw_dns_stats.get("systemEnforcement") or {})
                    if not merged_enf:
                        merged_enf = live_enf
                    else:
                        merged_enf["backupPresent"] = live_enf.get("backupPresent", False)
                        merged_enf["isElevated"] = live_enf.get("isElevated", False)
                    merged_enf.setdefault("processKillEnabled", bool(self.settings.enforce_process_kill))
                    merged_enf.setdefault("nativeBlockPopupEnabled", bool(self.settings.native_block_popup))
                    merged_enf.setdefault("blockDohEndpoints", bool(self.settings.block_doh_endpoints))
                    raw_dns_stats["systemEnforcement"] = merged_enf
                dns_stats_payload = DnsProxyStatsSchema.model_validate(raw_dns_stats)
            except Exception:
                dns_stats_payload = None

        hb_req = HeartbeatRequest(
            deviceId=str(state["device_id"]),
            status=status_enum,
            usedMinutesToday=int(state["used_minutes_today"]),
            entertainmentRemaining=int(state["entertainment_remaining"]),
            policyVersion=int(state["policy_version"]),
            offlineBufferedCount=self.store.count_unsynced_events(),
            graceExpired=grace.grace_expired,
            quotaLocked=is_quota_locked,
            scheduleLocked=is_schedule_locked,
            graceRemainingSeconds=grace_rem,
            activeWarningLevel=warn_lvl,
            isIdlePaused=is_idle,
            idleSeconds=get_os_idle_seconds(),
            clockTamperCount=tamper_cnt,
            lastClockTamperMessage=tamper_msg,
            categoryUsageSeconds=cat_usage_sec,
            activeCategory=state.get("active_category"),
            activeProcesses=proc_report.running_executables[:20],
            discoveredApps=discovered_payload,
            dnsStats=dns_stats_payload,
        )

        if self._external_client is None:
            try:
                self.settings.verify_server_pin_if_configured()
            except CertificatePinningError as exc:
                logger.warning("Heartbeat aborted due to TLS cert pin mismatch: %s", exc)
                return None

        owns_client = self._external_client is None
        client = self._client_cm()
        try:
            resp = await client.post(
                "/api/v1/agent-sync/heartbeat",
                headers=self._auth_headers(),
                json=hb_req.model_dump(),
            )
            if resp.status_code == 401 and await self.refresh_tokens(client=client):
                resp = await client.post(
                    "/api/v1/agent-sync/heartbeat",
                    headers=self._auth_headers(),
                    json=hb_req.model_dump(),
                )
            resp.raise_for_status()
            hb = HeartbeatResponse.model_validate(resp.json())

            was_expired = self.store.mark_server_contact()
            if was_expired:
                self.store.enqueue_event(
                    TelemetryEventInput(
                        idempotencyKey=new_idempotency_key("grace-recovered"),
                        eventType="grace_recovered",
                        occurredAt=utc_iso(),
                        details={"deviceId": str(state["device_id"])},
                    )
                )

            for pending_cmd in hb.pendingCommands:
                self.apply_emergency_command(pending_cmd.model_dump())
                await client.post(
                    f"/api/v1/agent-sync/commands/{pending_cmd.id}/ack",
                    headers=self._auth_headers(),
                    json={"deviceId": str(state["device_id"]), "status": "acked"},
                )

            if hb.policyOutdated:
                await self.pull_policy(client=client)
            if discovered and (
                hb.policyOutdated
                or any(r.source == "seed" for r in self.store.get_policy().apps)
            ):
                self.store.merge_discovered_apps(discovered)

            await self.flush_buffered_events(client=client)
            await self.flush_unsynced_requests(client=client)
            await self.flush_pending_consent(client=client)
            await self.pull_reports(client=client)
            return hb
        except httpx.HTTPError as exc:
            logger.warning(
                "Heartbeat sync to %s failed: %s", self.settings.server_url, exc
            )
            return None
        finally:
            if owns_client:
                await client.aclose()

    def build_agent_ws_url(self) -> str:
        state = self.store.get_state_row()
        device_id = str(state["device_id"])
        token = str(state.get("access_token") or "")
        base = self.settings.server_url.rstrip("/")
        if base.startswith("https://"):
            ws_base = "wss://" + base.removeprefix("https://")
        elif base.startswith("http://"):
            ws_base = "ws://" + base.removeprefix("http://")
        else:
            ws_base = f"wss://{base}"
        return f"{ws_base}/ws/agent/{device_id}?token={token}"

    async def run_ws_listener_once(self) -> None:
        import websockets

        state = self.store.get_state_row()
        if not state.get("access_token"):
            return

        self.settings.verify_server_pin_if_configured()
        ws_url = self.build_agent_ws_url()
        connect_kwargs: dict[str, Any] = {"ping_interval": 20, "ping_timeout": 10}
        if ws_url.startswith("wss://"):
            ssl_ctx = self.settings.build_ws_ssl_context()
            if ssl_ctx is not None:
                connect_kwargs["ssl"] = ssl_ctx

        async with websockets.connect(ws_url, **connect_kwargs) as ws:
            pins = self.settings.parsed_cert_pins
            if pins and ws_url.startswith("wss://"):
                ssl_obj = ws.transport.get_extra_info("ssl_object") if ws.transport else None
                cert_der = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
                if not cert_der or not verify_cert_pin(cert_der, pins):
                    await ws.close()
                    raise CertificatePinningError(
                        "WebSocket TLS certificate pin mismatch; connection refused."
                    )
            async for raw in ws:
                if self._stop_requested.is_set():
                    break
                try:
                    frame = json.loads(raw)
                except Exception:
                    continue
                if frame.get("type") == "emergency:command":
                    cmd = frame.get("payload") or {}
                    self.apply_emergency_command(cmd)
                    await ws.send(
                        json.dumps(
                            {
                                "type": "command:ack",
                                "payload": {
                                    "commandId": cmd.get("id"),
                                    "deviceId": str(state["device_id"]),
                                    "status": "acked",
                                    "appliedAt": utc_iso(),
                                },
                            }
                        )
                    )
                elif frame.get("type") == "policy:updated":
                    try:
                        await self.pull_policy()
                        if self._cached_discovered_apps:
                            self.store.merge_discovered_apps(self._cached_discovered_apps)
                    except Exception:
                        logger.debug("Immediate pull_policy on policy:updated failed", exc_info=True)
                    self._schedule_post_policy_sync()
                elif frame.get("type") == "apps:rescan":
                    self._force_rescan_next = True
                    self._wake_loops()
                elif frame.get("type") == "report:updated":
                    try:
                        await self.pull_reports()
                    except Exception:
                        pass

    async def run_background_loops(self) -> None:
        self._ensure_loop_events()

        async def _initial_discovery_once() -> None:
            try:
                await self.refresh_discovered_apps(force=False)
            except Exception:
                logger.debug("Initial background OS app discovery failed", exc_info=True)

        async def _heartbeat_loop() -> None:
            while not self._stop_requested.is_set():
                try:
                    await self._ensure_dns_enforcement_once()
                    await self.send_heartbeat_once()
                except Exception:
                    logger.debug("Heartbeat cycle error", exc_info=True)
                state = self.store.get_state_row()
                wait_sec = (
                    float(self.settings.heartbeat_interval_sec)
                    if state.get("access_token")
                    else min(5.0, float(self.settings.heartbeat_interval_sec))
                )
                await self._wait_interruptible(wait_sec)

        async def _ws_loop() -> None:
            backoff = 1.0
            while not self._stop_requested.is_set():
                state = self.store.get_state_row()
                if not state.get("access_token"):
                    # Wait when not enrolled yet so we never spin and starve Uvicorn's event loop
                    await self._wait_interruptible(2.0)
                    continue

                try:
                    await self.run_ws_listener_once()
                    backoff = 1.0
                    if not self._stop_requested.is_set():
                        await self._wait_interruptible(1.0)
                except Exception:
                    await self._wait_interruptible(backoff)
                    backoff = min(30.0, backoff * 2.0)

        async def _usage_quota_loop() -> None:
            last_mono = time.monotonic()
            mono_acc = 0.0
            prev_schedule_locked = bool(self.store.get_state_row().get("schedule_locked"))
            while not self._stop_requested.is_set():
                await asyncio.sleep(2.0)
                if self._stop_requested.is_set():
                    break
                now_mono = time.monotonic()
                delta_f = max(0.0, now_mono - last_mono)
                last_mono = now_mono
                mono_acc += delta_f
                elapsed = int(mono_acc)
                mono_acc -= float(elapsed)
                if elapsed <= 0:
                    continue
                try:
                    grace = evaluate_offline_grace(self.store, self.settings)
                    policy = self.store.get_policy()
                    idle_sec = get_os_idle_seconds()
                    active_cat = detect_active_category(policy)
                    tick_res = self.store.advance_usage_tick(
                        elapsed,
                        now=utc_now(),
                        mono_now=now_mono,
                        idle_seconds=idle_sec,
                        active_category=active_cat,
                        apply_grace=True,
                        fail_open_active=grace.fail_open_active,
                    )
                    curr_schedule_locked = bool(tick_res.get("schedule_locked"))
                    if (
                        tick_res.get("quota_just_triggered")
                        or tick_res.get("clock_tampered")
                        or curr_schedule_locked != prev_schedule_locked
                    ):
                        prev_schedule_locked = curr_schedule_locked
                        await self._enforce_processes_once(grace.enforce_strict_controls)
                        await self.send_heartbeat_once()
                    prev_schedule_locked = curr_schedule_locked
                except Exception:
                    logger.debug("Usage quota tick error", exc_info=True)

        async def _enforce_loop() -> None:
            while not self._stop_requested.is_set():
                try:
                    grace = evaluate_offline_grace(self.store, self.settings)
                    await self._enforce_processes_once(grace.enforce_strict_controls)
                except Exception:
                    logger.debug("Process monitor cycle error", exc_info=True)
                await self._wait_interruptible(
                    max(2.0, float(self.settings.process_poll_interval_sec))
                )

        async def _retention_loop() -> None:
            while not self._stop_requested.is_set():
                try:
                    self.store.purge_expired_records(self.settings.retention_days)
                except Exception:
                    logger.debug("Local retention purge error", exc_info=True)
                await self._wait_interruptible(21600.0)

        await asyncio.gather(
            _initial_discovery_once(),
            _heartbeat_loop(),
            _ws_loop(),
            _usage_quota_loop(),
            _enforce_loop(),
            _retention_loop(),
        )

    def _get_enforce_lock(self) -> asyncio.Lock:
        if self._enforce_lock is None:
            self._enforce_lock = asyncio.Lock()
        return self._enforce_lock

    async def _enforce_processes_once(self, enforce_strict: bool):
        async with self._get_enforce_lock():
            policy = self.store.get_policy()
            state = self.store.get_state_row()
            device_locked = (
                bool(state.get("locked_by_parent"))
                or bool(state.get("quota_locked"))
                or bool(state.get("schedule_locked"))
            ) and not bool(policy.limitPausedToday)
            proc_report = await asyncio.to_thread(
                scan_and_enforce_processes,
                policy,
                enforce_strict=enforce_strict,
                allow_kill=self.settings.enforce_process_kill,
                device_locked=device_locked,
            )
            dialog_shown_this_cycle = False
            for ev in proc_report.matched_events:
                pid_val = ev.get("pid")
                app_id = str(ev.get("appId") or "app")
                if pid_val is not None:
                    pid_key = (app_id, int(pid_val))
                    if pid_key in self._seen_blocked_pids:
                        continue
                popup = BlockedProcessPopupSchema(
                    id=f"pop-{new_idempotency_key('pop')[:10]}",
                    appId=app_id,
                    appName=str(ev.get("appName") or ev.get("processName") or "Ứng dụng"),
                    processName=str(ev.get("processName") or ""),
                    executablePath=ev.get("executablePath"),
                    matchedBy=ev.get("matchedBy") or "process_name",  # type: ignore[arg-type]
                    matchedSha256=ev.get("matchedSha256"),
                    pid=pid_val,
                    reason=str(ev.get("reason") or "Ứng dụng tạm bị chặn theo thỏa thuận gia đình."),
                    durationLabel=ev.get("durationLabel"),
                    occurredAt=utc_iso(),
                    terminated=bool(ev.get("terminated")),
                    acknowledged=False,
                )
                recorded = self.store.record_blocked_popup(popup)
                if pid_val is not None:
                    if len(self._seen_blocked_pids) >= 512:
                        self._seen_blocked_pids.clear()
                    self._seen_blocked_pids.add((app_id, int(pid_val)))
                now_mono = time.monotonic()
                is_lock_block = popup.matchedBy == "device_lock"
                dialog_key = (
                    ("__device_lock__", "__all__")
                    if is_lock_block
                    else (popup.appId, popup.processName.lower())
                )
                key_cooldown = 15.0 if is_lock_block else 3.0
                global_cooldown = 2.0
                can_show_native = (
                    self.settings.native_block_popup
                    and recorded
                    and not dialog_shown_this_cycle
                    and (now_mono - self._last_any_dialog_mono >= global_cooldown)
                    and (now_mono - self._last_dialog_shown.get(dialog_key, -1e9) >= key_cooldown)
                )
                if can_show_native:
                    opened = show_native_block_dialog(
                        app_name=popup.appName,
                        process_name=popup.processName,
                        reason=popup.reason,
                        matched_by=popup.matchedBy,
                        matched_sha256=popup.matchedSha256,
                        duration_label=popup.durationLabel,
                    )
                    if opened:
                        dialog_shown_this_cycle = True
                        self._last_any_dialog_mono = now_mono
                        self._last_dialog_shown[dialog_key] = now_mono
                if recorded:
                    event_type = (
                        "process_renamed_detected"
                        if popup.matchedBy == "sha256"
                        else "app_blocked"
                    )
                    self.store.enqueue_event(
                        TelemetryEventInput(
                            idempotencyKey=new_idempotency_key("blk"),
                            eventType=event_type,  # type: ignore[arg-type]
                            occurredAt=popup.occurredAt,
                            appName=popup.appName,
                            details={
                                "processName": popup.processName,
                                "matchedBy": popup.matchedBy,
                                "matchedSha256": popup.matchedSha256,
                                "terminated": popup.terminated,
                                "summary": f"Đã chặn {popup.processName} ({popup.appName}) — {popup.reason}",
                            },
                        )
                    )
            return proc_report

    def stop(self) -> None:
        self._stop_requested.set()
        self._post_policy_pending = False
        if self._post_policy_task is not None and not self._post_policy_task.done():
            try:
                if self._loop is not None:
                    self._loop.call_soon_threadsafe(self._post_policy_task.cancel)
                else:
                    self._post_policy_task.cancel()
            except Exception:
                pass
        if self._loop is not None and self._stop_event is not None:
            try:
                self._loop.call_soon_threadsafe(self._stop_event.set)
            except RuntimeError:
                pass

