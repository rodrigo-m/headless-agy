"""Integration and security tests for the FastAPI BFF endpoints."""

from __future__ import annotations

from collections.abc import AsyncIterator

from fastapi.testclient import TestClient

from app.auth import SessionStore, UserSession
from app.config import (
    BIGQUERY_SCOPE,
    DRIVE_FILE_SCOPE,
    DRIVE_READONLY_SCOPE,
    Settings,
)
from app.main import create_app


class FakeAgentManager:
    def __init__(self) -> None:
        self.closed_sessions: list[str] = []

    async def stream_chat(
        self, session: UserSession, message: str
    ) -> AsyncIterator[str]:
        yield f"Echo({session.masked_email}): "
        yield message

    async def close_session(self, session_id: str | None) -> None:
        if session_id:
            self.closed_sessions.append(session_id)

    async def close_all(self) -> None:
        return None


def _make_client(
    *, dev_adc_auth: bool = False, https_only: bool = False
) -> tuple[TestClient, SessionStore, FakeAgentManager]:
    settings = Settings(
        google_cloud_project="test-project",
        llm_model="gemini-4-hydrogen",
        llm_location="global",
        dev_adc_auth=dev_adc_auth,
        https_only=https_only,
    )
    store = SessionStore(ttl_seconds=600)
    manager = FakeAgentManager()
    app = create_app(settings=settings, session_store=store, agent_manager=manager)  # type: ignore[arg-type]
    return TestClient(app, client=("127.0.0.1", 50000)), store, manager


def test_security_headers_present_on_index() -> None:
    client, _, _ = _make_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert "default-src 'self'" in resp.headers["content-security-policy"]
    assert "unsafe-inline" not in resp.headers["content-security-policy"]
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert "camera=()" in resp.headers["permissions-policy"]


def test_chat_requires_authentication() -> None:
    client, _, _ = _make_client()
    resp = client.post("/api/chat", json={"message": "List datasets"})
    assert resp.status_code == 401
    assert resp.headers.get("cache-control") == "no-store"


def test_chat_enforces_csrf_and_streams_sse() -> None:
    client, store, _ = _make_client()
    session = store.create_session(
        email="admin@example.com",
        access_token="secret-oauth-token",
        expires_in=3600,
        auth_mode="oauth",
    )
    client.cookies.set("agy_session", session.session_id)

    # Missing CSRF token -> 403
    no_csrf = client.post("/api/chat", json={"message": "List datasets"})
    assert no_csrf.status_code == 403

    # Valid CSRF token -> 200 SSE stream, access token never leaked
    ok = client.post(
        "/api/chat",
        json={"message": "List datasets"},
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert ok.status_code == 200
    assert "text/event-stream" in ok.headers["content-type"]
    assert "ad***@example.com" in ok.text
    assert "List datasets" in ok.text
    assert "secret-oauth-token" not in ok.text


def test_api_me_never_exposes_access_token() -> None:
    client, store, _ = _make_client()
    session = store.create_session(
        email="admin@example.com",
        access_token="secret-oauth-token",
        expires_in=3600,
        auth_mode="oauth",
        granted_scopes=frozenset(
            {BIGQUERY_SCOPE, DRIVE_READONLY_SCOPE, DRIVE_FILE_SCOPE}
        ),
    )
    client.cookies.set("agy_session", session.session_id)

    resp = client.get("/api/me")
    assert resp.status_code == 200
    body = resp.json()
    assert body["authenticated"] is True
    assert body["user_label"] == "ad***@example.com"
    assert body["drive_connected"] is True
    assert body["drive_write_enabled"] is True
    assert "search_files" in body["mcp_tools"]
    assert "create_file" in body["mcp_tools"]
    assert "trash_file" not in body["mcp_tools"]
    assert "access_token" not in body
    assert "secret-oauth-token" not in resp.text


def test_api_me_gracefully_handles_missing_drive_scopes() -> None:
    client, store, _ = _make_client()
    session = store.create_session(
        email="admin@example.com",
        access_token="secret-oauth-token",
        expires_in=3600,
        auth_mode="oauth",
        granted_scopes=frozenset({BIGQUERY_SCOPE}),
    )
    client.cookies.set("agy_session", session.session_id)

    resp = client.get("/api/me")
    assert resp.status_code == 200
    body = resp.json()
    assert body["drive_connected"] is False
    assert body["drive_write_enabled"] is False
    assert "execute_sql_readonly" in body["mcp_tools"]
    assert "search_files" not in body["mcp_tools"]


def test_logout_closes_agent_and_clears_session() -> None:
    client, store, manager = _make_client()
    session = store.create_session(
        email="admin@example.com",
        access_token="secret-oauth-token",
        expires_in=3600,
        auth_mode="oauth",
    )
    client.cookies.set("agy_session", session.session_id)

    # Missing CSRF -> 403
    assert client.post("/auth/logout").status_code == 403

    # Valid CSRF -> 200 and agent closed
    resp = client.post(
        "/auth/logout", headers={"X-CSRF-Token": session.csrf_token}
    )
    assert resp.status_code == 200
    assert session.session_id in manager.closed_sessions
    assert store.get_session(session.session_id) is None


def test_dev_adc_disabled_by_default() -> None:
    client, _, _ = _make_client(dev_adc_auth=False)
    resp = client.post("/auth/dev-adc")
    assert resp.status_code == 404


def test_dev_adc_blocked_under_https_and_cross_site() -> None:
    https_client, _, _ = _make_client(dev_adc_auth=True, https_only=True)
    assert https_client.post("/auth/dev-adc").status_code == 404
    assert "strict-transport-security" in https_client.get("/").headers

    local_client, _, _ = _make_client(dev_adc_auth=True, https_only=False)
    resp = local_client.post(
        "/auth/dev-adc", headers={"Sec-Fetch-Site": "cross-site"}
    )
    assert resp.status_code == 403


def test_api_me_unauthenticated_omits_project_and_model() -> None:
    client, _, _ = _make_client()
    resp = client.get("/api/me")
    assert resp.status_code == 200
    body = resp.json()
    assert body["authenticated"] is False
    assert "project" not in body
    assert "model" not in body
