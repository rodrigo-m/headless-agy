"""Google OAuth 2.0 + PKCE authentication and server-side BFF session management."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import logging
import secrets
import time
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlencode

import google.auth
import google.auth.transport.requests
import httpx
from google.oauth2 import id_token as google_id_token

from app.config import (
    BIGQUERY_SCOPE,
    DRIVE_FILE_SCOPE,
    DRIVE_READONLY_SCOPE,
    Settings,
)

logger = logging.getLogger(__name__)

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"
BASE_OAUTH_SCOPES: tuple[str, ...] = (
    "openid",
    "email",
    "profile",
    BIGQUERY_SCOPE,
)
DRIVE_OAUTH_SCOPES: tuple[str, ...] = (
    DRIVE_READONLY_SCOPE,
    DRIVE_FILE_SCOPE,
)
PENDING_STATE_TTL_SECONDS = 300
MAX_PENDING_OAUTH = 1000
MAX_SESSIONS = 1000


def validate_allowed_domain(
    allowed_domain: str,
    *,
    email: str,
    hd: str | None = None,
    require_hd: bool = True,
) -> None:
    """Enforce optional Google Workspace domain restriction."""
    if not allowed_domain:
        return
    expected = allowed_domain.strip().lower()
    email_matches = email.lower().endswith(f"@{expected}")
    if require_hd:
        hd_matches = isinstance(hd, str) and hd.lower() == expected
        if not (hd_matches and email_matches):
            raise ValueError("Account domain is not permitted")
    elif not email_matches:
        raise ValueError("Account domain is not permitted")


def get_oauth_scopes(settings: Settings) -> tuple[str, ...]:
    """Return the OAuth 2.0 scopes requested during Google sign-in."""
    if settings.drive_mcp_enabled:
        return BASE_OAUTH_SCOPES + DRIVE_OAUTH_SCOPES
    return BASE_OAUTH_SCOPES


def mask_email(email: str) -> str:
    """Mask email PII before surfacing it in UI labels."""
    if "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    prefix = local[:2] if len(local) >= 2 else local[:1]
    return f"{prefix}***@{domain}"


@dataclass(slots=True)
class UserSession:
    """Server-side authenticated session holding the user's OAuth 2.0 access token."""

    session_id: str
    email: str
    masked_email: str
    access_token: str
    csrf_token: str
    expires_at: float
    auth_mode: Literal["oauth", "dev_adc"]
    granted_scopes: frozenset[str] = field(default_factory=frozenset)

    @property
    def is_expired(self) -> bool:
        return time.time() >= self.expires_at

    @property
    def has_drive_read(self) -> bool:
        return DRIVE_READONLY_SCOPE in self.granted_scopes

    @property
    def has_drive_write(self) -> bool:
        return DRIVE_FILE_SCOPE in self.granted_scopes


@dataclass(slots=True)
class _PendingOAuthState:
    code_verifier: str
    expires_at: float


class SessionStore:
    """In-memory server-side session and OAuth PKCE state store."""

    def __init__(self, ttl_seconds: int = 3300) -> None:
        self._ttl_seconds = ttl_seconds
        self._sessions: dict[str, UserSession] = {}
        self._pending_oauth: dict[str, _PendingOAuthState] = {}

    def create_oauth_state(self) -> tuple[str, str]:
        """Create a single-use OAuth state and PKCE S256 code_challenge."""
        self._prune_pending()
        while len(self._pending_oauth) >= MAX_PENDING_OAUTH:
            self._pending_oauth.pop(next(iter(self._pending_oauth)), None)
        state = secrets.token_urlsafe(32)
        code_verifier = secrets.token_urlsafe(64)
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        self._pending_oauth[state] = _PendingOAuthState(
            code_verifier=code_verifier,
            expires_at=time.time() + PENDING_STATE_TTL_SECONDS,
        )
        return state, code_challenge

    def consume_oauth_state(self, state: str) -> str | None:
        """Consume and return the PKCE code_verifier for a valid, unexpired state."""
        self._prune_pending()
        entry = self._pending_oauth.pop(state, None)
        if entry is None or time.time() >= entry.expires_at:
            return None
        return entry.code_verifier

    def create_session(
        self,
        *,
        email: str,
        access_token: str,
        expires_in: int | None,
        auth_mode: Literal["oauth", "dev_adc"],
        granted_scopes: frozenset[str] = frozenset(),
    ) -> UserSession:
        """Create and store a new server-side session with CSPRNG ID and CSRF token."""
        self.pop_expired_sessions()
        while len(self._sessions) >= MAX_SESSIONS:
            self._sessions.pop(next(iter(self._sessions)), None)
        ttl = self._ttl_seconds
        if expires_in is not None and expires_in > 60:
            # Leave a 60-second safety margin before token expiry.
            ttl = min(ttl, expires_in - 60)
        session = UserSession(
            session_id=secrets.token_urlsafe(32),
            email=email,
            masked_email=mask_email(email),
            access_token=access_token,
            csrf_token=secrets.token_urlsafe(32),
            expires_at=time.time() + ttl,
            auth_mode=auth_mode,
            granted_scopes=granted_scopes,
        )
        self._sessions[session.session_id] = session
        return session

    def get_session(self, session_id: str | None) -> UserSession | None:
        if not session_id:
            return None
        session = self._sessions.get(session_id)
        if session is None:
            return None
        if session.is_expired:
            self._sessions.pop(session_id, None)
            return None
        return session

    def delete_session(self, session_id: str | None) -> None:
        if session_id:
            self._sessions.pop(session_id, None)

    @staticmethod
    def verify_csrf(session: UserSession, provided_token: str | None) -> bool:
        if not provided_token:
            return False
        return hmac.compare_digest(session.csrf_token, provided_token)

    def _prune_pending(self) -> None:
        now = time.time()
        expired = [k for k, v in self._pending_oauth.items() if now >= v.expires_at]
        for key in expired:
            self._pending_oauth.pop(key, None)

    def pop_expired_sessions(self) -> list[str]:
        """Remove and return IDs of all expired sessions."""
        now = time.time()
        expired = [k for k, v in self._sessions.items() if now >= v.expires_at]
        for key in expired:
            self._sessions.pop(key, None)
        return expired


def build_google_authorize_url(
    settings: Settings, *, state: str, code_challenge: str
) -> str:
    """Build the Google OAuth 2.0 Authorization Code + PKCE redirect URL."""
    params = {
        "client_id": settings.google_client_id,
        "redirect_uri": settings.oauth_redirect_uri,
        "response_type": "code",
        "scope": " ".join(get_oauth_scopes(settings)),
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "access_type": "online",
        "prompt": "select_account",
    }
    if settings.allowed_domain:
        params["hd"] = settings.allowed_domain
    return f"{GOOGLE_AUTH_URL}?{urlencode(params)}"


async def exchange_code_for_tokens(
    settings: Settings, *, code: str, code_verifier: str
) -> tuple[str, str, int, frozenset[str]]:
    """Exchange an authorization code for a verified user email, access token, and granted scopes."""
    payload = {
        "client_id": settings.google_client_id,
        "client_secret": settings.google_client_secret,
        "code": code,
        "code_verifier": code_verifier,
        "grant_type": "authorization_code",
        "redirect_uri": settings.oauth_redirect_uri,
    }
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(GOOGLE_TOKEN_URL, data=payload)
    if resp.status_code != 200:
        logger.warning("Google token exchange failed with status %d", resp.status_code)
        raise ValueError("OAuth token exchange failed")

    data = resp.json()
    raw_id_token = data.get("id_token")
    access_token = data.get("access_token")
    expires_in = int(data.get("expires_in", 3600))
    raw_scope = data.get("scope", "")
    granted_scopes = (
        frozenset(raw_scope.split()) if isinstance(raw_scope, str) else frozenset()
    )
    if not raw_id_token or not access_token:
        raise ValueError("Missing id_token or access_token in OAuth response")

    # Verify the OIDC ID Token signature, audience, and expiration.
    def _verify() -> dict:
        req = google.auth.transport.requests.Request()
        return google_id_token.verify_oauth2_token(
            raw_id_token, req, audience=settings.google_client_id
        )

    claims = await asyncio.to_thread(_verify)
    email = claims.get("email", "")
    if not email or not claims.get("email_verified"):
        raise ValueError("Google account email is missing or not verified")

    validate_allowed_domain(
        settings.allowed_domain,
        email=email,
        hd=claims.get("hd"),
        require_hd=True,
    )

    return email, access_token, expires_in, granted_scopes


async def mint_dev_adc_session_tokens(
    settings: Settings,
) -> tuple[str, str, int, frozenset[str]]:
    """Local-only fallback: mint an OAuth access token from local ADC credentials.

    TODO(security): Local development convenience only. Never enable in production.
    """

    def _get_adc_token() -> tuple[str, int]:
        creds, _ = google.auth.default(
            scopes=[
                "https://www.googleapis.com/auth/cloud-platform",
                "https://www.googleapis.com/auth/bigquery",
                "https://www.googleapis.com/auth/userinfo.email",
                "openid",
            ]
        )
        creds.refresh(google.auth.transport.requests.Request())
        if not creds.token:
            raise ValueError("ADC credentials did not yield an access token")
        expires_in = 3300
        if creds.expiry:
            remaining = int(creds.expiry.timestamp() - time.time())
            if remaining > 60:
                expires_in = remaining
        return creds.token, expires_in

    access_token, expires_in = await asyncio.to_thread(_get_adc_token)

    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(
            GOOGLE_USERINFO_URL,
            headers={"Authorization": f"Bearer {access_token}"},
        )
    if resp.status_code != 200:
        raise ValueError("Unable to verify local ADC token identity")

    info = resp.json()
    email = info.get("email", "")
    if not email:
        raise ValueError("Local ADC token does not include an email identity")

    validate_allowed_domain(
        settings.allowed_domain,
        email=email,
        require_hd=False,
    )

    return email, access_token, expires_in, frozenset({BIGQUERY_SCOPE})
