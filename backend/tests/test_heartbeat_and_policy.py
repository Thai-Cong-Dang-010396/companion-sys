from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from ogk_agent.config import AgentSettings
from ogk_agent.local_store import AgentLocalStore
from ogk_agent.sync_worker import AgentSyncWorker


def _enroll_test_device(
    server_client: TestClient, parent_headers: dict[str, str]
) -> dict[str, str]:
    code_res = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": "PC-HB", "childName": "An", "childAge": 11},
    ).json()
    paired = server_client.post(
        "/api/v1/enrollment/pair",
        json={
            "code": code_res["code"],
            "deviceFingerprint": "fp-heartbeat-test-001",
            "deviceName": "PC-HB",
        },
    ).json()
    return paired


@pytest.mark.asyncio
async def test_heartbeat_60s_detects_policy_mismatch_and_updates_sqlite_cache(
    server_app,
    server_client: TestClient,
    parent_headers: dict[str, str],
    agent_settings: AgentSettings,
    agent_store: AgentLocalStore,
) -> None:
    paired = _enroll_test_device(server_client, parent_headers)
    device_id = paired["deviceId"]
    agent_store.save_credentials(
        device_id=device_id,
        device_fingerprint="fp-heartbeat-test-001",
        access_token=paired["accessToken"],
        refresh_token=paired["refreshToken"],
        policy_version=paired["policyVersion"],
    )

    # Parent updates an app rule -> server bumps policyVersion to 2
    toggle_resp = server_client.patch(
        f"/api/v1/devices/{device_id}/apps/app-puzzle",
        headers=parent_headers,
        json={"enabled": False},
    )
    assert toggle_resp.status_code == 200

    # Agent sends heartbeat with old policyVersion = 1 via ASGI transport
    transport = httpx.ASGITransport(app=server_app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver"
    ) as async_client:
        worker = AgentSyncWorker(
            agent_store, agent_settings, http_client=async_client
        )
        hb = await worker.send_heartbeat_once()

    assert hb is not None
    assert hb.policyOutdated is True
    assert hb.latestPolicyVersion == 2

    # Worker automatically pulled GET /api/v1/agent-sync/policy and updated SQLite cache
    cached_policy = agent_store.get_policy()
    assert cached_policy.policyVersion == 2
    puzzle_rule = next(a for a in cached_policy.apps if a.id == "app-puzzle")
    assert puzzle_rule.enabled is False


def test_agent_online_turns_offline_when_disconnected_and_stale(
    server_client: TestClient,
    parent_headers: dict[str, str],
    db_manager,
) -> None:
    from datetime import datetime, timedelta, timezone
    from ogk_server.models import Device
    from ogk_server.services import build_state_snapshot
    from ogk_server.ws_hub import WsConnectionHub

    paired = _enroll_test_device(server_client, parent_headers)
    device_id = paired["deviceId"]

    with db_manager.session() as db:
        dev = db.get(Device, device_id)
        assert dev is not None
        dev.online = True
        dev.last_seen_at = datetime.now(timezone.utc) - timedelta(seconds=180)
        db.commit()

        hub = WsConnectionHub()
        snap = build_state_snapshot(db, dev, ws_hub=hub)
        assert snap.agentOnline is False
        assert snap.deviceInfo is not None
        assert snap.deviceInfo.online is False


def test_agent_settings_loads_env_file_when_cwd_is_system32_like(
    tmp_path, monkeypatch
) -> None:
    from ogk_agent.config import get_agent_settings

    env_file = tmp_path / "agent.env"
    env_file.write_text(
        "OGK_LOCAL_TOKEN=token-from-programdata\n"
        "OGK_AGENT_SERVER_URL=https://192.168.0.104:8443\n",
        encoding="utf-8",
    )
    other_cwd = tmp_path / "fake_system32"
    other_cwd.mkdir()

    monkeypatch.setenv("OGK_ENV_FILE", str(env_file))
    monkeypatch.delenv("OGK_LOCAL_TOKEN", raising=False)
    monkeypatch.delenv("OGK_AGENT_SERVER_URL", raising=False)
    monkeypatch.chdir(other_cwd)

    loaded = get_agent_settings()
    assert loaded.local_token == "token-from-programdata"
    assert loaded.server_url == "https://192.168.0.104:8443"

