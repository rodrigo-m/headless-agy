"""Unit tests for the Interactions API Antigravity managed agent manager."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.agy_service import AgentManager
from app.auth import UserSession
from app.config import BIGQUERY_SCOPE, DRIVE_READONLY_SCOPE, Settings


class _FakeAsyncInteractions:
    def __init__(self, streams: list[list[object]]) -> None:
        self.calls: list[dict] = []
        self._streams = list(streams)

    async def create(self, **kwargs):
        self.calls.append(kwargs)
        events = self._streams.pop(0)

        async def _gen():
            for ev in events:
                yield ev

        return _gen()


class _FakeGenAIClient:
    def __init__(self, streams: list[list[object]]) -> None:
        self.interactions_api = _FakeAsyncInteractions(streams)
        self.closed = False
        self.aio = SimpleNamespace(
            interactions=self.interactions_api,
            aclose=self._aclose,
        )

    async def _aclose(self) -> None:
        self.closed = True


def _make_session(
    *,
    session_id: str = "sess-1",
    access_token: str = "tok-1",
    scopes: frozenset[str] | None = None,
) -> UserSession:
    return UserSession(
        session_id=session_id,
        csrf_token="csrf-1",
        email="alice@example.com",
        masked_email="al***@example.com",
        access_token=access_token,
        expires_at=9999999999.0,
        auth_mode="oauth",
        granted_scopes=scopes if scopes is not None else frozenset({BIGQUERY_SCOPE}),
    )


async def test_stream_chat_invokes_antigravity_managed_agent_and_chains_turns() -> None:
    turn1_events = [
        SimpleNamespace(
            event_type="interaction.created",
            interaction=SimpleNamespace(id="int-1"),
        ),
        SimpleNamespace(
            event_type="step.delta",
            delta=SimpleNamespace(type="text", text="Hello "),
        ),
        SimpleNamespace(
            event_type="step.delta",
            delta=SimpleNamespace(type="text", text="world"),
        ),
        SimpleNamespace(
            event_type="interaction.completed",
            interaction=SimpleNamespace(id="int-1", environment_id="env-1"),
        ),
    ]
    turn2_events = [
        SimpleNamespace(
            event_type="step.delta",
            delta=SimpleNamespace(type="text", text="Follow-up"),
        ),
        SimpleNamespace(
            event_type="interaction.completed",
            interaction=SimpleNamespace(id="int-2"),
        ),
    ]
    fake_client = _FakeGenAIClient([turn1_events, turn2_events])
    settings = Settings(
        google_cloud_project="test-project",
        agy_agent="antigravity-preview-05-2026",
        llm_model="gemini-4-hydrogen",
        llm_location="global",
    )
    manager = AgentManager(settings, client=fake_client)  # type: ignore[arg-type]
    session = _make_session(
        scopes=frozenset({BIGQUERY_SCOPE, DRIVE_READONLY_SCOPE}),
    )

    chunks_1 = [c async for c in manager.stream_chat(session, "List datasets")]
    assert "".join(chunks_1) == "Hello world"

    call_1 = fake_client.interactions_api.calls[0]
    assert call_1["agent"] == "antigravity-preview-05-2026"
    assert call_1["environment"] == "remote"
    assert call_1["background"] is True
    assert call_1["stream"] is True
    assert "agent_config" not in call_1
    assert "previous_interaction_id" not in call_1
    tool_names = [t["name"] for t in call_1["tools"]]
    assert tool_names == ["bigquery", "drive"]
    assert call_1["tools"][0]["headers"]["Authorization"] == "Bearer tok-1"
    assert "allowed_tools" not in call_1["tools"][0]

    chunks_2 = [c async for c in manager.stream_chat(session, "Now show sales")]
    assert "".join(chunks_2) == "Follow-up"
    call_2 = fake_client.interactions_api.calls[1]
    assert call_2["previous_interaction_id"] == "int-1"
    assert call_2["environment"] == "env-1"

    await manager.close_all()
    assert fake_client.closed is True


async def test_stream_chat_raises_on_error_event() -> None:
    error_events = [
        SimpleNamespace(
            event_type="error",
            error=SimpleNamespace(message="Permission denied"),
        )
    ]
    fake_client = _FakeGenAIClient([error_events])
    manager = AgentManager(Settings(), client=fake_client)  # type: ignore[arg-type]
    session = _make_session()

    with pytest.raises(RuntimeError, match="Permission denied"):
        _ = [c async for c in manager.stream_chat(session, "Fail")]
