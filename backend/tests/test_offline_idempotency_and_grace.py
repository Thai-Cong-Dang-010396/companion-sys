from __future__ import annotations

from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from ogk_agent.config import AgentSettings
from ogk_agent.grace_policy import evaluate_offline_grace
from ogk_agent.local_store import AgentLocalStore
from ogk_agent.sync_worker import AgentSyncWorker
from ogk_shared.schemas import TelemetryEventInput, utc_iso, utc_now


@pytest.mark.asyncio
async def test_batch_sync_idempotency_key_prevents_double_counting(
    server_app,
    server_client: TestClient,
    parent_headers: dict[str, str],
    agent_settings: AgentSettings,
    agent_store: AgentLocalStore,
) -> None:
    code = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": "PC-Idem", "childName": "An", "childAge": 11},
    ).json()["code"]
    paired = server_client.post(
        "/api/v1/enrollment/pair",
        json={"code": code, "deviceFingerprint": "fp-idem-001"},
    ).json()
    device_id = paired["deviceId"]

    agent_store.save_credentials(
        device_id=device_id,
        device_fingerprint="fp-idem-001",
        access_token=paired["accessToken"],
        refresh_token=paired["refreshToken"],
        policy_version=paired["policyVersion"],
    )

    # Buffer offline events in SQLite WAL
    ev1 = TelemetryEventInput(
        idempotencyKey="tick-offline-001",
        eventType="usage_tick",
        occurredAt=utc_iso(),
        durationMinutes=15,
        appName="Phần mềm Toán",
        domainCategory="Học tập",
    )
    ev2 = TelemetryEventInput(
        idempotencyKey="tick-offline-002",
        eventType="usage_tick",
        occurredAt=utc_iso(),
        durationMinutes=10,
        appName="Trình xem video",
        domainCategory="Giải trí",
    )
    assert agent_store.enqueue_event(ev1) is True
    assert agent_store.enqueue_event(ev1) is False  # local SQLite dedup
    assert agent_store.enqueue_event(ev2) is True

    transport = httpx.ASGITransport(app=server_app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver"
    ) as async_client:
        worker = AgentSyncWorker(
            agent_store, agent_settings, http_client=async_client
        )
        first_sync = await worker.flush_buffered_events()
        assert first_sync is not None
        assert first_sync.acceptedCount == 2
        assert first_sync.duplicateCount == 0
        assert first_sync.totalUsedMinutesToday == 25

        # Replay exact same batch directly to server -> server MUST deduplicate via idempotency_key
        replay_resp = await async_client.post(
            "/api/v1/agent-sync/events/batch",
            headers={"Authorization": f"Bearer {paired['accessToken']}"},
            json={
                "deviceId": device_id,
                "events": [ev1.model_dump(), ev2.model_dump()],
            },
        )
        assert replay_resp.status_code == 200
        replay = replay_resp.json()
        assert replay["acceptedCount"] == 0
        assert replay["duplicateCount"] == 2
        assert replay["totalUsedMinutesToday"] == 25


@pytest.mark.asyncio
async def test_offline_grace_fail_open_after_3_days_and_audit_sync(
    server_app,
    server_client: TestClient,
    parent_headers: dict[str, str],
    agent_settings: AgentSettings,
    agent_store: AgentLocalStore,
) -> None:
    code = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": "PC-Grace", "childName": "An", "childAge": 11},
    ).json()["code"]
    paired = server_client.post(
        "/api/v1/enrollment/pair",
        json={"code": code, "deviceFingerprint": "fp-grace-001"},
    ).json()
    device_id = paired["deviceId"]
    agent_store.save_credentials(
        device_id=device_id,
        device_fingerprint="fp-grace-001",
        access_token=paired["accessToken"],
        refresh_token=paired["refreshToken"],
        policy_version=paired["policyVersion"],
    )

    now = utc_now()
    # Day 2 (2 days 23 hours offline) -> strictly within OFFLINE_GRACE_DAYS=3
    agent_store.set_last_server_contact_at(now - timedelta(days=2, hours=23))
    eval_before = evaluate_offline_grace(agent_store, agent_settings, now=now)
    assert eval_before.grace_expired is False
    assert eval_before.fail_open_active is False
    assert eval_before.enforce_strict_controls is True

    # Day 3+ (3 days 5 minutes continuous offline) -> fail-open triggers + audit event buffered
    agent_store.set_last_server_contact_at(now - timedelta(days=3, minutes=5))
    eval_after = evaluate_offline_grace(agent_store, agent_settings, now=now)
    assert eval_after.grace_expired is True
    assert eval_after.fail_open_active is True
    assert eval_after.enforce_strict_controls is False
    assert agent_store.count_unsynced_events() == 1

    # Reconnect: heartbeat syncs buffered fail-open audit event to OGK-Server
    transport = httpx.ASGITransport(app=server_app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver"
    ) as async_client:
        worker = AgentSyncWorker(
            agent_store, agent_settings, http_client=async_client
        )
        hb = await worker.send_heartbeat_once()
        assert hb is not None

    audit_resp = server_client.get(
        f"/api/v1/devices/{device_id}/audit-logs",
        headers=parent_headers,
    )
    assert audit_resp.status_code == 200
    actions = [a["action"] for a in audit_resp.json()]
    assert "offline_grace_fail_open_reported" in actions
