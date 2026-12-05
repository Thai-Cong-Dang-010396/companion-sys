from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient

from ogk_agent.config import AgentSettings
from ogk_agent.local_store import AgentLocalStore
from ogk_shared.schemas import utc_now


def test_local_agent_api_requires_x_ogk_local_token(
    agent_local_client: TestClient,
    agent_settings: AgentSettings,
) -> None:
    # Missing token -> 401
    missing = agent_local_client.get("/api/v1/agent/status")
    assert missing.status_code == 401

    # Wrong token -> 401
    wrong = agent_local_client.get(
        "/api/v1/agent/status",
        headers={"X-OGK-Local-Token": "wrong-token"},
    )
    assert wrong.status_code == 401

    # Valid token -> 200 with React-compatible AgentStatusResponse fields
    ok = agent_local_client.get(
        "/api/v1/agent/status",
        headers={"X-OGK-Local-Token": agent_settings.local_token},
    )
    assert ok.status_code == 200
    data = ok.json()
    assert data["childName"] == "An"
    assert data["serviceStatus"] == "running"
    assert data["paired"] is False
    assert isinstance(data["allowedCategories"], list)
    assert isinstance(data["blockReasons"], list)
    assert isinstance(data["apps"], list)


def test_local_agent_api_reflects_fail_open_after_3_days_and_buffers_request(
    agent_local_client: TestClient,
    agent_settings: AgentSettings,
    agent_store: AgentLocalStore,
) -> None:
    agent_store.set_last_server_contact_at(utc_now() - timedelta(days=4))

    status_resp = agent_local_client.get(
        "/api/v1/agent/status",
        headers={"X-OGK-Local-Token": agent_settings.local_token},
    )
    assert status_resp.status_code == 200
    payload = status_resp.json()
    assert payload["graceExpired"] is True
    assert payload["limitPausedToday"] is True
    assert payload["serviceStatus"] == "paused"

    # Child clicks "Xin thêm giờ" while offline -> stored locally in SQLite WAL
    req_resp = agent_local_client.post(
        "/api/v1/agent/requests",
        headers={"X-OGK-Local-Token": agent_settings.local_token},
        json={
            "type": "extra_time",
            "title": "Xin thêm 20 phút",
            "reason": "Con cần nộp bài Khoa học.",
            "minutesDelta": 20,
        },
    )
    assert req_resp.status_code == 200
    assert req_resp.json()["status"] == "pending"
    assert len(agent_store.list_unsynced_requests()) == 1

    after_resp = agent_local_client.get(
        "/api/v1/agent/status",
        headers={"X-OGK-Local-Token": agent_settings.local_token},
    )
    assert after_resp.status_code == 200
    assert after_resp.json()["unsyncedRequestCount"] == 1
