"""Per-user Antigravity Managed Agent manager via Gemini Interactions API."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any

from google import genai

from app.auth import UserSession
from app.config import (
    BIGQUERY_MCP_URL,
    DRIVE_FILE_WRITE_TOOLS,
    DRIVE_MCP_URL,
    DRIVE_READONLY_TOOLS,
    READONLY_BQ_TOOLS,
    Settings,
)

logger = logging.getLogger(__name__)


def resolve_drive_tools(settings: Settings, session: UserSession) -> list[str]:
    """Return the allowlisted Drive MCP tools permitted for this session's granted scopes."""
    if not settings.drive_mcp_enabled:
        return []
    tools: list[str] = []
    if session.has_drive_read:
        tools.extend(DRIVE_READONLY_TOOLS)
    if session.has_drive_write:
        tools.extend(DRIVE_FILE_WRITE_TOOLS)
    return tools


@dataclass
class _ManagedSession:
    access_token_hash: str
    previous_interaction_id: str | None = None
    environment_id: str | None = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class AgentManager:
    """Manages per-user Antigravity managed agent conversations over Vertex AI ADC."""

    def __init__(
        self,
        settings: Settings,
        client: genai.Client | None = None,
    ) -> None:
        self._settings = settings
        self._client = client or self._create_client()
        self._sessions: dict[str, _ManagedSession] = {}
        self._registry_lock = asyncio.Lock()

    def _create_client(self) -> genai.Client:
        """Create a Google GenAI client authenticated via Vertex AI ADC (v1beta1)."""
        return genai.Client(
            vertexai=True,
            project=self._settings.google_cloud_project,
            location=self._settings.llm_location,
        )

    def _build_system_instruction(self, session: UserSession) -> str:
        drive_tools = resolve_drive_tools(self._settings, session)
        instructions_parts = [
            f"You are a concise, accurate data analyst and productivity assistant for "
            f"Google Cloud project '{self._settings.google_cloud_project}'. "
            f"Always use the registered BigQuery MCP tools to inspect datasets, "
            f"table schemas, and execute read-only SQL queries, and always pass "
            f"projectId='{self._settings.google_cloud_project}' in every BigQuery "
            f"MCP tool call unless the user explicitly specifies another project. "
            f"Never fabricate query results; if a tool returns an IAM or permission "
            f"error, explain clearly that Google enforced the signed-in user's permissions. "
            f"Never use shell commands, Python scripts, or web searches to hunt for "
            f"Google Cloud credentials, BigQuery data, or Google Drive files."
        ]
        if drive_tools:
            drive_guidance = (
                "You also have access to the signed-in user's Google Drive via the "
                "registered Drive MCP tools. Use them to search, inspect metadata, "
                "and read file content when relevant (including cross-referencing "
                "Drive documents with BigQuery data)."
            )
            if session.has_drive_write:
                drive_guidance += (
                    " You may also create, copy, or update app-created files in the "
                    "user's Drive when the user asks you to save or export results."
                )
            instructions_parts.append(drive_guidance)
        else:
            instructions_parts.append(
                "Google Drive MCP is currently disabled in this environment. "
                "If the user asks to list, search, read, or modify Google Drive files, "
                "do NOT run any tools or sandbox commands; respond immediately and "
                "concisely explaining that Google Drive MCP is currently disabled."
            )
        return " ".join(instructions_parts)

    def _build_mcp_tools(self, session: UserSession) -> list[dict[str, Any]]:
        """Build remote MCP server tool definitions with end-user OAuth pass-through."""
        auth_headers = {
            "Authorization": f"Bearer {session.access_token}",
            "X-goog-user-project": self._settings.google_cloud_project,
        }
        tools: list[dict[str, Any]] = [
            {
                "type": "mcp_server",
                "name": "bigquery",
                "url": BIGQUERY_MCP_URL,
                "headers": auth_headers,
            }
        ]
        drive_tools = resolve_drive_tools(self._settings, session)
        if drive_tools:
            tools.append(
                {
                    "type": "mcp_server",
                    "name": "drive",
                    "url": DRIVE_MCP_URL,
                    "headers": auth_headers,
                }
            )
        return tools

    def _build_interaction_request(
        self,
        session: UserSession,
        message: str,
        previous_interaction_id: str | None = None,
        environment_id: str | None = None,
    ) -> dict[str, Any]:
        """Build the Vertex AI Interactions API payload for the Antigravity managed agent."""
        params: dict[str, Any] = {
            "agent": self._settings.agy_agent,
            "input": message,
            "environment": environment_id or "remote",
            "system_instruction": self._build_system_instruction(session),
            "tools": self._build_mcp_tools(session),
            "background": True,
            "stream": True,
        }
        if previous_interaction_id:
            params["previous_interaction_id"] = previous_interaction_id
        return params

    async def _get_or_create(self, session: UserSession) -> _ManagedSession:
        token_fp = hashlib.sha256(session.access_token.encode("utf-8")).hexdigest()
        async with self._registry_lock:
            existing = self._sessions.get(session.session_id)
            if existing is not None and existing.access_token_hash == token_fp:
                return existing
            managed = _ManagedSession(access_token_hash=token_fp)
            self._sessions[session.session_id] = managed
            return managed

    async def stream_chat(
        self, session: UserSession, message: str
    ) -> AsyncIterator[str]:
        """Stream response chunks from the Antigravity managed agent."""
        managed = await self._get_or_create(session)
        async with managed.lock:
            params = self._build_interaction_request(
                session,
                message,
                previous_interaction_id=managed.previous_interaction_id,
                environment_id=managed.environment_id,
            )
            stream = await self._client.aio.interactions.create(**params)
            async for event in stream:
                event_type = getattr(event, "event_type", None)
                if event_type == "interaction.completed":
                    interaction = getattr(event, "interaction", None)
                    interaction_id = getattr(interaction, "id", None)
                    if interaction_id:
                        managed.previous_interaction_id = interaction_id
                    env_id = getattr(interaction, "environment_id", None)
                    if env_id:
                        managed.environment_id = env_id
                elif event_type == "step.delta":
                    delta = getattr(event, "delta", None)
                    if getattr(delta, "type", None) == "text":
                        text = getattr(delta, "text", None)
                        if text:
                            yield text
                elif event_type == "error":
                    err = getattr(event, "error", None)
                    err_msg = getattr(err, "message", None) or "Agent interaction failed."
                    logger.warning("Antigravity managed agent error: %s", err_msg)
                    raise RuntimeError(err_msg)

    async def close_session(self, session_id: str | None) -> None:
        """Clear conversation state for a single user session."""
        if not session_id:
            return
        async with self._registry_lock:
            self._sessions.pop(session_id, None)

    async def close_all(self) -> None:
        """Clear all user sessions and close the GenAI client on shutdown."""
        async with self._registry_lock:
            self._sessions.clear()
        try:
            aio = getattr(self._client, "aio", None)
            if aio is not None and hasattr(aio, "aclose"):
                await aio.aclose()
            elif hasattr(self._client, "close"):
                self._client.close()
        except Exception:
            logger.exception("Error while closing GenAI client")
