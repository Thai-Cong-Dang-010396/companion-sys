from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from ogk_agent.config import AgentSettings
from ogk_agent.local_store import AgentLocalStore
from ogk_shared.schemas import OfflineGraceMode, TelemetryEventInput, utc_iso, utc_now


@dataclass(frozen=True)
class OfflineGraceEvaluation:
    offline_seconds: int
    grace_limit_seconds: int
    grace_remaining_seconds: int
    grace_expired: bool
    mode: OfflineGraceMode
    fail_open_active: bool
    enforce_strict_controls: bool


def evaluate_offline_grace(
    store: AgentLocalStore,
    settings: AgentSettings,
    now: datetime | None = None,
) -> OfflineGraceEvaluation:
    """
    Evaluates the N-day offline grace policy (default N = 3 days, fail-open).

    - Within [0, N days): Agent strictly enforces locally cached SQLite policy,
      counts screen time, and buffers telemetry events.
    - After N continuous offline days:
      * fail_open: relaxes strict enforcement (unblocks apps/time limits), marks
        grace_expired=True, and buffers a 'grace_fail_open' audit event to sync
        when connectivity returns.
      * fail_closed: keeps strict enforcement active (configurable via env).
    """
    current = now or utc_now()
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)

    row = store.get_state_row()
    last_contact_raw = str(row["last_server_contact_at"])
    last_contact = datetime.fromisoformat(last_contact_raw)
    if last_contact.tzinfo is None:
        last_contact = last_contact.replace(tzinfo=timezone.utc)

    grace_days = max(1, settings.offline_grace_days)
    grace_limit = timedelta(days=grace_days)
    elapsed = max(timedelta(0), current - last_contact)

    offline_seconds = int(elapsed.total_seconds())
    grace_limit_seconds = int(grace_limit.total_seconds())
    grace_remaining_seconds = max(0, grace_limit_seconds - offline_seconds)
    grace_expired = elapsed >= grace_limit

    was_expired = bool(row["grace_expired"])
    if grace_expired and not was_expired:
        store.set_grace_expired(True)
        store.enqueue_event(
            TelemetryEventInput(
                idempotencyKey=f"grace-fail-open-{last_contact.strftime('%Y%m%d%H%M%S')}",
                eventType="grace_fail_open",
                occurredAt=utc_iso(current),
                durationMinutes=0,
                details={
                    "offlineDays": round(offline_seconds / 86400, 2),
                    "configuredGraceDays": grace_days,
                    "graceMode": settings.offline_grace_mode.value,
                    "reason": "Continuous disconnection exceeded OFFLINE_GRACE_DAYS threshold",
                },
            )
        )
    elif not grace_expired and was_expired:
        store.set_grace_expired(False)

    fail_open_active = (
        grace_expired and settings.offline_grace_mode == OfflineGraceMode.FAIL_OPEN
    )
    enforce_strict_controls = not fail_open_active

    return OfflineGraceEvaluation(
        offline_seconds=offline_seconds,
        grace_limit_seconds=grace_limit_seconds,
        grace_remaining_seconds=grace_remaining_seconds,
        grace_expired=grace_expired,
        mode=settings.offline_grace_mode,
        fail_open_active=fail_open_active,
        enforce_strict_controls=enforce_strict_controls,
    )
