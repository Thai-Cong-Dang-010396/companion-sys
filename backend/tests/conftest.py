from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ogk_agent.config import AgentSettings
from ogk_agent.local_api import create_agent_local_app
from ogk_agent.local_store import AgentLocalStore
from ogk_server.config import ServerSettings
from ogk_server.database import DatabaseManager
from ogk_server.main import create_server_app
from ogk_shared.schemas import OfflineGraceMode


@pytest.fixture()
def server_settings(tmp_path: Path) -> ServerSettings:
    db_file = tmp_path / "ogk_server_test.db"
    return ServerSettings(
        OGK_ENV="test",
        OGK_SERVER_DB_URL=f"sqlite:///{db_file}",
        OGK_JWT_SECRET="test-secret-32-bytes-minimum-key!!",
        OGK_ACCESS_TOKEN_MINUTES=30,
        OGK_REFRESH_TOKEN_DAYS=30,
        OGK_ENROLLMENT_TTL_MINUTES=10,
        OGK_DEFAULT_PARENT_USERNAME="phuhuynh@ogk.local",
        OGK_DEFAULT_PARENT_PASSWORD="test-parent-password",
        OFFLINE_GRACE_DAYS=3,
        OFFLINE_GRACE_MODE=OfflineGraceMode.FAIL_OPEN,
    )


@pytest.fixture()
def db_manager(server_settings: ServerSettings) -> DatabaseManager:
    return DatabaseManager(server_settings.db_url)


@pytest.fixture()
def server_app(server_settings: ServerSettings, db_manager: DatabaseManager):
    return create_server_app(settings=server_settings, db_manager=db_manager)


@pytest.fixture()
def server_client(server_app) -> TestClient:
    with TestClient(server_app) as client:
        yield client


@pytest.fixture()
def parent_headers(
    server_client: TestClient, server_settings: ServerSettings
) -> dict[str, str]:
    resp = server_client.post(
        "/api/v1/auth/login",
        json={
            "username": server_settings.default_parent_username,
            "password": server_settings.default_parent_password,
        },
    )
    assert resp.status_code == 200
    token = resp.json()["token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def agent_settings(tmp_path: Path) -> AgentSettings:
    return AgentSettings(
        OGK_AGENT_HOST="127.0.0.1",
        OGK_AGENT_PORT=17890,
        OGK_LOCAL_TOKEN="local-test-token-12345",
        OGK_AGENT_SERVER_URL="http://testserver",
        OGK_AGENT_DB_PATH=str(tmp_path / "agent_cache.db"),
        OFFLINE_GRACE_DAYS=3,
        OFFLINE_GRACE_MODE=OfflineGraceMode.FAIL_OPEN,
    )


@pytest.fixture()
def agent_store(agent_settings: AgentSettings) -> AgentLocalStore:
    store = AgentLocalStore(agent_settings.resolved_db_path)
    yield store
    store.close()


@pytest.fixture()
def agent_local_client(
    agent_settings: AgentSettings, agent_store: AgentLocalStore
) -> TestClient:
    app = create_agent_local_app(settings=agent_settings, store=agent_store)
    with TestClient(app) as client:
        yield client
