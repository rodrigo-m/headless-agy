"""Unit tests for OAuth PKCE state, email masking, and server-side sessions."""

from __future__ import annotations

import time
from urllib.parse import parse_qs, urlparse

import pytest

from app.auth import (
    SessionStore,
    build_google_authorize_url,
    mask_email,
    validate_allowed_domain,
)
from app.config import (
    BIGQUERY_SCOPE,
    DRIVE_FILE_SCOPE,
    DRIVE_READONLY_SCOPE,
    Settings,
)


def test_mask_email() -> None:
    assert mask_email("admin@example.com") == "ad***@example.com"
    assert mask_email("a@example.com") == "a***@example.com"
    assert mask_email("invalid") == "***"


def test_oauth_pkce_state_is_single_use() -> None:
    store = SessionStore(ttl_seconds=300)
    state, challenge = store.create_oauth_state()
    assert state
    assert challenge
    verifier = store.consume_oauth_state(state)
    assert verifier is not None
    assert store.consume_oauth_state(state) is None


def test_session_lifecycle_and_csrf() -> None:
    store = SessionStore(ttl_seconds=300)
    session = store.create_session(
        email="admin@example.com",
        access_token="tok-123",
        expires_in=3600,
        auth_mode="oauth",
    )
    assert store.get_session(session.session_id) is session
    assert store.verify_csrf(session, session.csrf_token) is True
    assert store.verify_csrf(session, "wrong-token") is False
    assert store.verify_csrf(session, None) is False

    store.delete_session(session.session_id)
    assert store.get_session(session.session_id) is None


def test_expired_session_is_rejected() -> None:
    store = SessionStore(ttl_seconds=300)
    session = store.create_session(
        email="admin@example.com",
        access_token="tok-123",
        expires_in=3600,
        auth_mode="oauth",
    )
    session.expires_at = time.time() - 1
    assert store.get_session(session.session_id) is None


def test_authorize_url_scopes_respect_drive_feature_flag() -> None:
    enabled_settings = Settings(
        google_client_id="client-id",
        google_client_secret="client-secret",
        drive_mcp_enabled=True,
    )
    enabled_url = build_google_authorize_url(
        enabled_settings, state="st-1", code_challenge="ch-1"
    )
    enabled_scopes = set(parse_qs(urlparse(enabled_url).query)["scope"][0].split())
    assert BIGQUERY_SCOPE in enabled_scopes
    assert DRIVE_READONLY_SCOPE in enabled_scopes
    assert DRIVE_FILE_SCOPE in enabled_scopes

    disabled_settings = Settings(
        google_client_id="client-id",
        google_client_secret="client-secret",
        drive_mcp_enabled=False,
    )
    disabled_url = build_google_authorize_url(
        disabled_settings, state="st-2", code_challenge="ch-2"
    )
    disabled_scopes = set(parse_qs(urlparse(disabled_url).query)["scope"][0].split())
    assert BIGQUERY_SCOPE in disabled_scopes
    assert DRIVE_READONLY_SCOPE not in disabled_scopes
    assert DRIVE_FILE_SCOPE not in disabled_scopes


def test_session_drive_scope_helpers() -> None:
    store = SessionStore(ttl_seconds=300)
    full = store.create_session(
        email="user@example.com",
        access_token="tok-1",
        expires_in=3600,
        auth_mode="oauth",
        granted_scopes=frozenset({BIGQUERY_SCOPE, DRIVE_READONLY_SCOPE, DRIVE_FILE_SCOPE}),
    )
    assert full.has_drive_read is True
    assert full.has_drive_write is True

    readonly = store.create_session(
        email="user@example.com",
        access_token="tok-2",
        expires_in=3600,
        auth_mode="oauth",
        granted_scopes=frozenset({BIGQUERY_SCOPE, DRIVE_READONLY_SCOPE}),
    )
    assert readonly.has_drive_read is True
    assert readonly.has_drive_write is False

    bq_only = store.create_session(
        email="user@example.com",
        access_token="tok-3",
        expires_in=3600,
        auth_mode="oauth",
        granted_scopes=frozenset({BIGQUERY_SCOPE}),
    )
    assert bq_only.has_drive_read is False
    assert bq_only.has_drive_write is False


def test_validate_allowed_domain_requires_matching_hd_for_oauth() -> None:
    validate_allowed_domain(
        "example.com", email="user@example.com", hd="example.com", require_hd=True
    )
    with pytest.raises(ValueError):
        validate_allowed_domain(
            "example.com", email="user@example.com", hd=None, require_hd=True
        )
    with pytest.raises(ValueError):
        validate_allowed_domain(
            "example.com", email="user@other.com", hd="example.com", require_hd=True
        )


def test_pop_expired_sessions_returns_expired_ids() -> None:
    store = SessionStore(ttl_seconds=300)
    s1 = store.create_session(
        email="user@example.com",
        access_token="tok-1",
        expires_in=3600,
        auth_mode="oauth",
    )
    s2 = store.create_session(
        email="user@example.com",
        access_token="tok-2",
        expires_in=3600,
        auth_mode="oauth",
    )
    s1.expires_at = time.time() - 1
    expired = store.pop_expired_sessions()
    assert expired == [s1.session_id]
    assert store.get_session(s1.session_id) is None
    assert store.get_session(s2.session_id) is s2
