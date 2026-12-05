from __future__ import annotations

from fastapi.testclient import TestClient

from ogk_agent.config import AgentSettings
from ogk_agent.local_store import AgentLocalStore
from ogk_shared.schemas import AgeTierId, PolicyBundleSchema, utc_iso


def test_profile_edit_age_tier_audit_logs_and_child_consent_sync(
    server_client: TestClient,
    parent_headers: dict[str, str],
) -> None:
    # 1. Pair device
    code_res = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": "PC-Cu", "childName": "An", "childAge": 10},
    ).json()
    paired = server_client.post(
        "/api/v1/enrollment/pair",
        json={
            "code": code_res["code"],
            "deviceFingerprint": "fp-profile-consent-001",
            "deviceName": "PC-Cu",
        },
    ).json()
    device_id = paired["deviceId"]
    agent_headers = {"Authorization": f"Bearer {paired['accessToken']}"}

    # 2. Parent updates child profile (name, age, deviceName + note)
    profile_resp = server_client.patch(
        f"/api/v1/devices/{device_id}/profile",
        headers=parent_headers,
        json={
            "childName": "Minh An",
            "childAge": 12,
            "deviceName": "Laptop-MinhAn",
            "note": "Con len lop 7 nen bo me cap nhat ho so.",
        },
    )
    assert profile_resp.status_code == 200
    snap_after_profile = profile_resp.json()
    assert snap_after_profile["deviceInfo"]["childName"] == "Minh An"
    assert snap_after_profile["deviceInfo"]["childAge"] == 12
    assert snap_after_profile["deviceInfo"]["deviceName"] == "Laptop-MinhAn"
    assert snap_after_profile["deviceInfo"]["consentPending"] is True
    assert snap_after_profile["auditLogs"]
    assert snap_after_profile["auditLogs"][0]["action"] == "device_profile_updated"

    # 3. Parent switches age tier -> applied in agent policy + audit log + consentPending=True
    tier_resp = server_client.put(
        f"/api/v1/devices/{device_id}/age-profile",
        headers=parent_headers,
        json={"ageTier": "12-14", "note": "Noi gioi han 3g/ngay theo tuoi moi."},
    )
    assert tier_resp.status_code == 200
    snap_after_tier = tier_resp.json()
    assert snap_after_tier["selectedAgeTier"] == "12-14"
    assert snap_after_tier["deviceInfo"]["consentPending"] is True

    # Agent fetches policy and synchronized reports
    agent_policy = server_client.get(
        "/api/v1/agent-sync/policy", headers=agent_headers
    ).json()
    assert agent_policy["ageTier"] == "12-14"
    assert agent_policy["dailyLimitMinutes"] == 180
    assert agent_policy["childName"] == "Minh An"
    assert agent_policy["childAge"] == 12
    assert agent_policy["deviceName"] == "Laptop-MinhAn"
    assert agent_policy["consentPending"] is True
    assert len(agent_policy["auditLogs"]) >= 2

    agent_reports = server_client.get(
        "/api/v1/agent-sync/reports", headers=agent_headers
    ).json()
    assert agent_reports["reports"] == snap_after_tier["reports"]
    assert agent_reports["weeklyUsage"] == snap_after_tier["weeklyUsage"]
    assert agent_reports["consentPending"] is True

    # 4. Child acknowledges consent once via agent-sync/consent
    consent_resp = server_client.post(
        "/api/v1/agent-sync/consent",
        headers=agent_headers,
        json={"policyVersion": agent_policy["policyVersion"]},
    )
    assert consent_resp.status_code == 200
    consent_data = consent_resp.json()
    assert consent_data["consentPending"] is False
    assert consent_data["consentAcknowledgedAt"]
    assert consent_data["auditLogs"][0]["action"] == "child_consent_acknowledged"

    # Second call does not duplicate consent log when consentPending is already False
    consent_resp_2 = server_client.post(
        "/api/v1/agent-sync/consent",
        headers=agent_headers,
        json={"policyVersion": agent_policy["policyVersion"]},
    )
    assert consent_resp_2.status_code == 200
    assert len(consent_resp_2.json()["auditLogs"]) == len(consent_data["auditLogs"])

    # Parent state reflects child consent acknowledgment & identical reports
    parent_state = server_client.get(
        f"/api/v1/devices/{device_id}/state", headers=parent_headers
    ).json()
    assert parent_state["deviceInfo"]["consentPending"] is False
    assert parent_state["deviceInfo"]["consentAcknowledgedAt"] == consent_data["consentAcknowledgedAt"]
    assert parent_state["reports"] == consent_data["reports"]
    assert parent_state["weeklyUsage"] == consent_data["weeklyUsage"]


def test_agent_local_consent_ack_clears_pending_once(
    agent_local_client: TestClient,
    agent_settings: AgentSettings,
    agent_store: AgentLocalStore,
) -> None:
    bundle = PolicyBundleSchema(
        deviceId="pc-local-consent",
        policyVersion=4,
        childName="Binh",
        childAge=13,
        deviceName="PC-Binh",
        consentDate="03/12/2026",
        consentPending=True,
        consentChangeSummary="Đổi chế độ quản lý: 12-14 tuổi",
        ageTier=AgeTierId.AGE_12_14,
        dailyLimitMinutes=180,
        bonusMinutes=0,
        entertainmentRemaining=45,
        limitPausedToday=False,
        lockedByParent=False,
        safeSearchEnabled=True,
        apps=[],
        webCategories=[],
        updatedAt=utc_iso(),
    )
    agent_store.save_policy(bundle)

    headers = {"X-OGK-Local-Token": agent_settings.local_token}
    status_before = agent_local_client.get("/api/v1/agent/status", headers=headers).json()
    assert status_before["consentPending"] is True
    assert status_before["childAge"] == 13
    assert status_before["profileTier"] == "12-14"

    ack_resp = agent_local_client.post("/api/v1/agent/consent/ack", headers=headers)
    assert ack_resp.status_code == 200
    status_after = ack_resp.json()
    assert status_after["consentPending"] is False
    assert status_after["consentAcknowledgedAt"]
    assert any(
        entry["action"] == "child_consent_acknowledged"
        for entry in status_after["auditLogs"]
    )


def test_parent_remote_lock_then_unlock_clears_lock_state(
    server_client: TestClient,
    parent_headers: dict[str, str],
) -> None:
    code_res = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": "PC-LockUnlock", "childName": "An", "childAge": 10},
    ).json()
    paired = server_client.post(
        "/api/v1/enrollment/pair",
        json={
            "code": code_res["code"],
            "deviceFingerprint": "fp-lock-unlock-001",
            "deviceName": "PC-LockUnlock",
        },
    ).json()
    device_id = paired["deviceId"]

    lock_resp = server_client.post(
        f"/api/v1/devices/{device_id}/remote-commands",
        headers=parent_headers,
        json={"type": "lock_now", "reason": "Đến giờ nghỉ"},
    )
    assert lock_resp.status_code == 200
    assert lock_resp.json()["type"] == "lock_now"

    locked_state = server_client.get(
        f"/api/v1/devices/{device_id}/state", headers=parent_headers
    ).json()
    assert locked_state["lockedByParent"] is True
    assert locked_state["remoteNotice"]["type"] == "lock_now"

    unlock_resp = server_client.post(
        f"/api/v1/devices/{device_id}/remote-commands",
        headers=parent_headers,
        json={"type": "unlock"},
    )
    assert unlock_resp.status_code == 200
    assert unlock_resp.json()["type"] == "unlock"

    unlocked_state = server_client.get(
        f"/api/v1/devices/{device_id}/state", headers=parent_headers
    ).json()
    assert unlocked_state["lockedByParent"] is False
    assert unlocked_state["remoteNotice"]["type"] == "unlock"


def test_custom_age_policy_bullets_and_weekday_weekend_quotas(
    server_client: TestClient,
    parent_headers: dict[str, str],
) -> None:
    code_res = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": "PC-CustomPolicy", "childName": "Minh", "childAge": 8},
    ).json()
    paired = server_client.post(
        "/api/v1/enrollment/pair",
        json={
            "code": code_res["code"],
            "deviceFingerprint": "fp-custom-policy-001",
            "deviceName": "PC-CustomPolicy",
        },
    ).json()
    device_id = paired["deviceId"]
    agent_headers = {"Authorization": f"Bearer {paired['accessToken']}"}

    custom_bullets = [
        "Chỉ dùng app học tập trong tuần",
        "90 phút ngày thường (T2–T6)",
        "150 phút cuối tuần (T7–CN)",
    ]
    upd_resp = server_client.put(
        f"/api/v1/devices/{device_id}/age-profile",
        headers=parent_headers,
        json={
            "ageTier": "6-8",
            "title": "Nề nếp tiểu học",
            "weekdayLimitMinutes": 90,
            "weekendLimitMinutes": 150,
            "bullets": custom_bullets,
            "note": "Điều chỉnh riêng ngày thường và cuối tuần.",
        },
    )
    assert upd_resp.status_code == 200
    snap = upd_resp.json()
    assert snap["selectedAgeTier"] == "6-8"
    assert snap["weekdayLimitMinutes"] == 90
    assert snap["weekendLimitMinutes"] == 150
    assert snap["activePolicyBullets"] == custom_bullets
    assert snap["deviceInfo"]["consentPending"] is True

    tier_card = next(p for p in snap["ageProfiles"] if p["id"] == "6-8")
    assert tier_card["title"] == "Nề nếp tiểu học"
    assert tier_card["weekdayLimitMinutes"] == 90
    assert tier_card["weekendLimitMinutes"] == 150
    assert tier_card["bullets"] == custom_bullets

    policy = server_client.get(
        "/api/v1/agent-sync/policy", headers=agent_headers
    ).json()
    assert policy["weekdayLimitMinutes"] == 90
    assert policy["weekendLimitMinutes"] == 150
    assert policy["activePolicyTitle"] == "Nề nếp tiểu học"
    assert policy["activePolicyBullets"] == custom_bullets

    reset_resp = server_client.put(
        f"/api/v1/devices/{device_id}/age-profile",
        headers=parent_headers,
        json={"ageTier": "6-8", "resetToDefault": True},
    )
    assert reset_resp.status_code == 200
    reset_snap = reset_resp.json()
    reset_card = next(p for p in reset_snap["ageProfiles"] if p["id"] == "6-8")
    assert reset_card["title"] == "Chặt chẽ"
    assert reset_card["weekdayLimitMinutes"] == 90
    assert reset_card["weekendLimitMinutes"] == 90


def test_three_minute_quota_auto_locks_child_device_and_unlocks(
    server_client: TestClient,
    parent_headers: dict[str, str],
    agent_local_client: TestClient,
    agent_settings: AgentSettings,
    agent_store: AgentLocalStore,
) -> None:
    code_res = server_client.post(
        "/api/v1/enrollment/codes",
        headers=parent_headers,
        json={"deviceName": "PC-Quota3m", "childName": "An", "childAge": 10},
    ).json()
    paired = server_client.post(
        "/api/v1/enrollment/pair",
        json={
            "code": code_res["code"],
            "deviceFingerprint": "fp-quota-3m-001",
            "deviceName": "PC-Quota3m",
        },
    ).json()
    device_id = paired["deviceId"]
    agent_headers = {"Authorization": f"Bearer {paired['accessToken']}"}

    # Parent sets exact 3-minute quota for testing & resets today's usage to 0
    quota_resp = server_client.put(
        f"/api/v1/devices/{device_id}/age-profile",
        headers=parent_headers,
        json={
            "ageTier": "9-11",
            "weekdayLimitMinutes": 3,
            "weekendLimitMinutes": 3,
            "resetUsageToday": True,
        },
    )
    assert quota_resp.status_code == 200
    assert quota_resp.json()["usedMinutesToday"] == 0
    assert quota_resp.json()["quotaLocked"] is False

    bundle_dict = server_client.get(
        "/api/v1/agent-sync/policy", headers=agent_headers
    ).json()
    bundle = PolicyBundleSchema.model_validate(bundle_dict)
    assert bundle.dailyLimitMinutes == 3
    assert bundle.usedMinutesToday == 0
    agent_store.save_policy(bundle)

    local_headers = {"X-OGK-Local-Token": agent_settings.local_token}

    # Advance 179 seconds: 1 second remaining -> still running, not locked
    tick_179 = agent_store.advance_usage_tick(179)
    assert tick_179["quota_locked"] is False
    assert tick_179["used_minutes_today"] == 2
    status_before = agent_local_client.get(
        "/api/v1/agent/status", headers=local_headers
    ).json()
    assert status_before["serviceStatus"] == "running"
    assert status_before["quotaLocked"] is False
    assert status_before["remainingSecondsToday"] == 1

    # Advance 1 more second (total 180s = 3m): exact quota reached -> auto locked
    tick_180 = agent_store.advance_usage_tick(1)
    assert tick_180["quota_locked"] is True
    assert tick_180["quota_just_triggered"] is True
    assert tick_180["used_minutes_today"] == 3

    status_locked = agent_local_client.get(
        "/api/v1/agent/status", headers=local_headers
    ).json()
    assert status_locked["serviceStatus"] == "locked"
    assert status_locked["quotaLocked"] is True
    assert status_locked["remainingSecondsToday"] == 0
    assert status_locked["osEmergencyCallsAllowed"] is True

    # Sync buffered telemetry + heartbeat back to OGK-Server -> parent sees quotaLocked=True
    pending_events = agent_store.fetch_pending_events(limit=50)
    assert any(ev.eventType == "quota_locked" for _, ev in pending_events)
    batch_resp = server_client.post(
        "/api/v1/agent-sync/events/batch",
        headers=agent_headers,
        json={
            "deviceId": device_id,
            "events": [ev.model_dump() for _, ev in pending_events],
        },
    )
    assert batch_resp.status_code == 200

    hb_resp = server_client.post(
        "/api/v1/agent-sync/heartbeat",
        headers=agent_headers,
        json={
            "deviceId": device_id,
            "policyVersion": bundle.policyVersion,
            "serviceStatus": "locked",
            "usedMinutesToday": 3,
            "quotaLocked": True,
            "agentVersion": "1.0.0",
        },
    )
    assert hb_resp.status_code == 200

    parent_locked_state = server_client.get(
        f"/api/v1/devices/{device_id}/state", headers=parent_headers
    ).json()
    assert parent_locked_state["quotaLocked"] is True
    assert parent_locked_state["usedMinutesToday"] == 3

    # Parent sends unlock command -> clears quota lock
    unlock_resp = server_client.post(
        f"/api/v1/devices/{device_id}/remote-commands",
        headers=parent_headers,
        json={"type": "unlock"},
    )
    assert unlock_resp.status_code == 200
    parent_unlocked_state = server_client.get(
        f"/api/v1/devices/{device_id}/state", headers=parent_headers
    ).json()
    assert parent_unlocked_state["quotaLocked"] is False
    assert parent_unlocked_state["limitPausedToday"] is True


