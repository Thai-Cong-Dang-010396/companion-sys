from __future__ import annotations

import hashlib
import hmac
import time
from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from ogk_server.config import ServerSettings
from ogk_server.database import DatabaseManager
from ogk_server.main import create_server_app
from ogk_server.models import ParentUser
from ogk_server.security import (
    _compute_hotp,
    hash_password,
    verify_password,
)
from ogk_shared.schemas import OfflineGraceMode, utc_now


def _current_totp_code(secret: str) -> str:
    counter = int(time.time() // 30)
    return _compute_hotp(secret, counter)


def test_password_hashing_and_legacy_pbkdf2_upgrade(
    server_client: TestClient,
    db_manager: DatabaseManager,
    server_settings: ServerSettings,
) -> None:
    hashed = hash_password("matkhau-an-toan-10")
    assert hashed.startswith(("$argon2id$", "$scrypt$", "scrypt$"))
    assert verify_password("matkhau-an-toan-10", hashed)
    assert not verify_password("sai-mat-khau-10", hashed)

    # Simulate a legacy pbkdf2_sha256 hash stored before upgrade
    salt = "legacysalt"
    legacy_digest = hashlib.pbkdf2_hmac(
        "sha256",
        server_settings.default_parent_password.encode("utf-8"),
        salt.encode("utf-8"),
        120_000,
    ).hex()
    legacy_hash = f"pbkdf2_sha256${salt}${legacy_digest}"

    with db_manager.SessionLocal() as db:
        parent = (
            db.query(ParentUser)
            .filter(ParentUser.username == server_settings.default_parent_username)
            .first()
        )
        assert parent is not None
        parent.password_hash = legacy_hash
        db.commit()

    resp = server_client.post(
        "/api/v1/auth/login",
        json={
            "username": server_settings.default_parent_username,
            "password": server_settings.default_parent_password,
        },
    )
    assert resp.status_code == 200
    assert resp.json()["token"]

    with db_manager.SessionLocal() as db:
        upgraded = (
            db.query(ParentUser)
            .filter(ParentUser.username == server_settings.default_parent_username)
            .first()
        )
        assert upgraded is not None
        assert not upgraded.password_hash.startswith("pbkdf2_sha256$")
        assert verify_password(
            server_settings.default_parent_password, upgraded.password_hash
        )


def test_min_10_char_password_policy_on_login_and_change_password(
    server_client: TestClient,
    parent_headers: dict[str, str],
    server_settings: ServerSettings,
) -> None:
    short_login = server_client.post(
        "/api/v1/auth/login",
        json={
            "username": server_settings.default_parent_username,
            "password": "123456789",
        },
    )
    assert short_login.status_code == 400

    short_change = server_client.post(
        "/api/v1/auth/change-password",
        headers=parent_headers,
        json={
            "currentPassword": server_settings.default_parent_password,
            "newPassword": "short9chr",
        },
    )
    assert short_change.status_code == 400

    ok_change = server_client.post(
        "/api/v1/auth/change-password",
        headers=parent_headers,
        json={
            "currentPassword": server_settings.default_parent_password,
            "newPassword": "mat-khau-moi-12-ky-tu",
        },
    )
    assert ok_change.status_code == 200

    relogin = server_client.post(
        "/api/v1/auth/login",
        json={
            "username": server_settings.default_parent_username,
            "password": "mat-khau-moi-12-ky-tu",
        },
    )
    assert relogin.status_code == 200


def test_account_lockout_15_minutes_after_5_failed_attempts(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "lockout_test.db"
    cfg = ServerSettings(
        OGK_ENV="test",
        OGK_SERVER_DB_URL=f"sqlite:///{db_file}",
        OGK_JWT_SECRET="test-secret-32-bytes-minimum-key!!",
        OGK_DEFAULT_PARENT_USERNAME="phuhuynh@ogk.local",
        OGK_DEFAULT_PARENT_PASSWORD="valid-parent-password-10",
        OGK_AUTH_MAX_FAILED_ATTEMPTS=5,
        OGK_AUTH_LOCKOUT_MINUTES=15,
        OGK_AUTH_RATE_LIMIT_MAX_REQUESTS=100,
        OFFLINE_GRACE_DAYS=3,
        OFFLINE_GRACE_MODE=OfflineGraceMode.FAIL_OPEN,
    )
    dbm = DatabaseManager(cfg.db_url)
    app = create_server_app(settings=cfg, db_manager=dbm)

    with TestClient(app) as client:
        for attempt in range(4):
            r = client.post(
                "/api/v1/auth/login",
                json={
                    "username": cfg.default_parent_username,
                    "password": f"wrong-password-{attempt}",
                },
            )
            assert r.status_code == 401

        # 5th failed attempt triggers HTTP 423 Locked with Retry-After
        r5 = client.post(
            "/api/v1/auth/login",
            json={
                "username": cfg.default_parent_username,
                "password": "wrong-password-final",
            },
        )
        assert r5.status_code == 423
        assert int(r5.headers["Retry-After"]) >= 800

        # Valid password is still blocked while locked_until is active
        blocked = client.post(
            "/api/v1/auth/login",
            json={
                "username": cfg.default_parent_username,
                "password": cfg.default_parent_password,
            },
        )
        assert blocked.status_code == 423

        # Expire lockout window in DB and verify login succeeds again
        with dbm.SessionLocal() as db:
            user = (
                db.query(ParentUser)
                .filter(ParentUser.username == cfg.default_parent_username)
                .first()
            )
            assert user is not None
            user.locked_until = utc_now() - timedelta(seconds=5)
            db.commit()

        ok = client.post(
            "/api/v1/auth/login",
            json={
                "username": cfg.default_parent_username,
                "password": cfg.default_parent_password,
            },
        )
        assert ok.status_code == 200


def test_ip_rate_limiting_returns_429(tmp_path: Path) -> None:
    db_file = tmp_path / "ratelimit_test.db"
    cfg = ServerSettings(
        OGK_ENV="test",
        OGK_SERVER_DB_URL=f"sqlite:///{db_file}",
        OGK_JWT_SECRET="test-secret-32-bytes-minimum-key!!",
        OGK_DEFAULT_PARENT_USERNAME="phuhuynh@ogk.local",
        OGK_DEFAULT_PARENT_PASSWORD="valid-parent-password-10",
        OGK_AUTH_RATE_LIMIT_MAX_REQUESTS=3,
        OGK_AUTH_RATE_LIMIT_WINDOW_SECONDS=60,
        OFFLINE_GRACE_DAYS=3,
        OFFLINE_GRACE_MODE=OfflineGraceMode.FAIL_OPEN,
    )
    app = create_server_app(settings=cfg, db_manager=DatabaseManager(cfg.db_url))

    with TestClient(app) as client:
        for _ in range(3):
            resp = client.post(
                "/api/v1/auth/login",
                json={
                    "username": cfg.default_parent_username,
                    "password": "wrong-password-10",
                },
            )
            assert resp.status_code == 401

        throttled = client.post(
            "/api/v1/auth/login",
            json={
                "username": cfg.default_parent_username,
                "password": cfg.default_parent_password,
            },
        )
        assert throttled.status_code == 429
        assert int(throttled.headers["Retry-After"]) >= 1


def test_totp_2fa_setup_challenge_login_and_disable(
    server_client: TestClient,
    parent_headers: dict[str, str],
    server_settings: ServerSettings,
) -> None:
    me_before = server_client.get("/api/v1/auth/me", headers=parent_headers)
    assert me_before.status_code == 200
    assert me_before.json()["totpEnabled"] is False

    setup = server_client.post("/api/v1/auth/totp/setup", headers=parent_headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert setup.json()["otpauthUri"].startswith("otpauth://totp/")

    bad_enable = server_client.post(
        "/api/v1/auth/totp/enable",
        headers=parent_headers,
        json={"code": "000000" if _current_totp_code(secret) != "000000" else "111111"},
    )
    assert bad_enable.status_code == 400

    enable = server_client.post(
        "/api/v1/auth/totp/enable",
        headers=parent_headers,
        json={"code": _current_totp_code(secret)},
    )
    assert enable.status_code == 200
    assert enable.json()["totpEnabled"] is True

    # Step 1 of 2FA login returns challengeToken and no full parent JWT
    step1 = server_client.post(
        "/api/v1/auth/login",
        json={
            "username": server_settings.default_parent_username,
            "password": server_settings.default_parent_password,
        },
    )
    assert step1.status_code == 200
    step1_data = step1.json()
    assert step1_data["requiresTotp"] is True
    assert step1_data["token"] == ""
    challenge_token = step1_data["challengeToken"]
    assert challenge_token

    # Challenge token must NOT grant access to protected parent endpoints
    forbidden = server_client.get(
        "/api/v1/devices",
        headers={"Authorization": f"Bearer {challenge_token}"},
    )
    assert forbidden.status_code == 403

    # Step 2 with valid TOTP completes login
    step2 = server_client.post(
        "/api/v1/auth/login/totp",
        json={"challengeToken": challenge_token, "code": _current_totp_code(secret)},
    )
    assert step2.status_code == 200
    full_token = step2.json()["token"]
    assert full_token

    # Disable TOTP requires password + valid code
    disable = server_client.post(
        "/api/v1/auth/totp/disable",
        headers={"Authorization": f"Bearer {full_token}"},
        json={
            "password": server_settings.default_parent_password,
            "code": _current_totp_code(secret),
        },
    )
    assert disable.status_code == 200
    assert disable.json()["totpEnabled"] is False
