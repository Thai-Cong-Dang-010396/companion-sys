from __future__ import annotations

import asyncio
import json
import socket
import threading
import time

import httpx
import pytest
import uvicorn
import websockets

from ogk_agent.config import AgentSettings
from ogk_agent.local_store import AgentLocalStore
from ogk_agent.sync_worker import AgentSyncWorker


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.asyncio
async def test_emergency_websocket_commands_under_5s_with_ack(
    server_app,
    tmp_path,
) -> None:
    port = _free_port()
    config = uvicorn.Config(
        server_app, host="127.0.0.1", port=port, log_level="error"
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_http = f"http://127.0.0.1:{port}"
    base_ws = f"ws://127.0.0.1:{port}"

    # Wait until live Uvicorn server is ready
    async with httpx.AsyncClient(base_url=base_http, timeout=5.0) as client:
        for _ in range(40):
            try:
                r = await client.get("/health")
                if r.status_code == 200:
                    break
            except Exception:
                await asyncio.sleep(0.05)

        login_res = (
            await client.post(
                "/api/v1/auth/login",
                json={
                    "username": "phuhuynh@ogk.local",
                    "password": "test-parent-password",
                },
            )
        ).json()
        parent_token = login_res["token"]
        p_headers = {"Authorization": f"Bearer {parent_token}"}

        code_res = (
            await client.post(
                "/api/v1/enrollment/codes",
                headers=p_headers,
                json={"deviceName": "PC-WS", "childName": "An", "childAge": 11},
            )
        ).json()
        paired = (
            await client.post(
                "/api/v1/enrollment/pair",
                json={
                    "code": code_res["code"],
                    "deviceFingerprint": "fp-ws-latency-001",
                },
            )
        ).json()
        device_id = paired["deviceId"]

        agent_cfg = AgentSettings(
            OGK_AGENT_SERVER_URL=base_http,
            OGK_AGENT_DB_PATH=str(tmp_path / "ws_agent.db"),
            OGK_LOCAL_TOKEN="ws-local-token",
        )
        store = AgentLocalStore(agent_cfg.resolved_db_path)
        store.save_credentials(
            device_id=device_id,
            device_fingerprint="fp-ws-latency-001",
            access_token=paired["accessToken"],
            refresh_token=paired["refreshToken"],
            policy_version=paired["policyVersion"],
        )
        worker = AgentSyncWorker(store, agent_cfg)

        parent_events: list[dict] = []
        async with websockets.connect(
            f"{base_ws}/ws?deviceId={device_id}"
        ) as parent_ws:
            await parent_ws.send(
                json.dumps(
                    {
                        "type": "auth:subscribe",
                        "payload": {"token": parent_token, "deviceId": device_id},
                    }
                )
            )
            ws_task = asyncio.create_task(worker.run_ws_listener_once())
            await asyncio.sleep(0.2)

            async def _drain_parent_ws() -> None:
                try:
                    while True:
                        raw = await asyncio.wait_for(parent_ws.recv(), timeout=1.5)
                        parent_events.append(json.loads(raw))
                except Exception:
                    pass

            for cmd_type in ("lock_now", "unlock", "add_minutes_15"):
                t0 = time.monotonic()
                cmd_resp = await client.post(
                    f"/api/v1/devices/{device_id}/remote-commands",
                    headers=p_headers,
                    json={"type": cmd_type},
                )
                elapsed = time.monotonic() - t0
                assert cmd_resp.status_code == 200
                assert elapsed < 5.0

            await _drain_parent_ws()
            worker.stop()
            ws_task.cancel()
            try:
                await ws_task
            except asyncio.CancelledError:
                pass

        # Verify Agent SQLite state applied all 3 commands & Parent UI received events
        state = store.get_state_row()
        policy = store.get_policy()
        assert bool(state["locked_by_parent"]) is False  # lock_now then unlock
        assert policy.bonusMinutes == 15  # add_minutes_15 applied
        event_types = {e["type"] for e in parent_events}
        assert "remote:command" in event_types
        assert "command:ack" in event_types
        store.close()

    server.should_exit = True
    thread.join(timeout=3.0)
