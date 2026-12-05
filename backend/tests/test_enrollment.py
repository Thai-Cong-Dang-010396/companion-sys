from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient

from ogk_server.database import DatabaseManager
from ogk_server.models import EnrollmentCode
from ogk_shared.schemas import utc_now


def test_enrollment_valid_code_and_token_refresh(
    server_client: TestClient,
    parent_headers: dict[str, str],
) -> None:
    # 0. Before any agent pairs, parent device list must be empty (no fake seed data)
    initial_devices_resp = server_client.get("/api/v1/devices", headers=parent_headers)
    assert initial_devices_resp.status_code == 200
    assert initial_devices_resp.json() == []

    # 1. Parent creates 8-char enrollment code (10-minute TTL)
    create_resp = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": "PC-Hoc-Tap", "childName": "An", "childAge": 11},
    )
    assert create_resp.status_code == 200
    created = create_resp.json()
    assert len(created["code"]) == 8
    assert created["expiresInSeconds"] == 600

    code_pending = server_client.get(
        f"/api/v1/enrollment/codes/{created['code']}",
        headers=parent_headers,
    )
    assert code_pending.status_code == 200
    assert code_pending.json()["status"] == "pending"

    # 2. Agent pairs using 8-char code + device_fingerprint
    pair_resp = server_client.post(
        "/api/v1/enrollment/pair",
        json={
            "code": created["code"],
            "deviceFingerprint": "fp-win11-machine-001",
            "deviceName": "PC-Hoc-Tap",
            "osVersion": "Windows 11 24H2",
        },
    )
    assert pair_resp.status_code == 200
    paired = pair_resp.json()
    assert paired["deviceId"].startswith("dev-")
    assert paired["accessToken"]
    assert paired["refreshToken"].startswith("ogk_rt_")

    code_used = server_client.get(
        f"/api/v1/enrollment/codes/{created['code']}",
        headers=parent_headers,
    )
    assert code_used.status_code == 200
    assert code_used.json()["status"] == "used"
    assert code_used.json()["usedDeviceId"] == paired["deviceId"]

    # 3. Single-use enforcement: reusing the same code fails with 409
    reuse_resp = server_client.post(
        "/api/v1/enrollment/pair",
        json={
            "code": created["code"],
            "deviceFingerprint": "fp-win11-machine-002",
        },
    )
    assert reuse_resp.status_code == 409

    # 4. Token refresh rotates refresh_token and issues fresh access_token
    refresh_resp = server_client.post(
        "/api/v1/enrollment/refresh",
        json={
            "deviceId": paired["deviceId"],
            "refreshToken": paired["refreshToken"],
        },
    )
    assert refresh_resp.status_code == 200
    refreshed = refresh_resp.json()
    assert refreshed["accessToken"]
    assert refreshed["refreshToken"] != paired["refreshToken"]

    # Old rotated refresh token cannot be replayed
    replay_resp = server_client.post(
        "/api/v1/enrollment/refresh",
        json={
            "deviceId": paired["deviceId"],
            "refreshToken": paired["refreshToken"],
        },
    )
    assert replay_resp.status_code == 401

    # 5. Parent device list includes the newly paired device with paired=True
    devices_resp = server_client.get("/api/v1/devices", headers=parent_headers)
    assert devices_resp.status_code == 200
    devices = devices_resp.json()
    matched = next(
        (item for item in devices if item["deviceId"] == paired["deviceId"]), None
    )
    assert matched is not None
    assert matched["paired"] is True


def test_enrollment_expired_code_rejected(
    server_client: TestClient,
    parent_headers: dict[str, str],
    db_manager: DatabaseManager,
) -> None:
    create_resp = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": "PC-Expired", "childName": "Binh", "childAge": 9},
    )
    assert create_resp.status_code == 200
    code = create_resp.json()["code"]

    # Backdate expiration past 10 minutes
    with db_manager.SessionLocal() as db:
        row = db.query(EnrollmentCode).filter(EnrollmentCode.code == code).first()
        assert row is not None
        row.expires_at = utc_now() - timedelta(minutes=1)
        db.commit()

    pair_resp = server_client.post(
        "/api/v1/enrollment/pair",
        json={
            "code": code,
            "deviceFingerprint": "fp-expired-001",
        },
    )
    assert pair_resp.status_code == 410
