"""FastAPI Backend-for-Frontend (BFF) for Headless AGY + Managed BigQuery MCP."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.agy_service import AgentManager, resolve_drive_tools
from app.auth import (
    SessionStore,
    UserSession,
    build_google_authorize_url,
    exchange_code_for_tokens,
    mint_dev_adc_session_tokens,
)
from app.config import READONLY_BQ_TOOLS, Settings, get_settings

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
LOCALHOST_CLIENTS = {"127.0.0.1", "::1", "localhost"}
SESSION_CLEANUP_INTERVAL_SECONDS = 60

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none';"
)


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)


def _set_session_cookie(
    response: Response, settings: Settings, session_id: str
) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=session_id,
        max_age=settings.session_ttl_seconds,
        httponly=True,
        secure=settings.https_only,
        samesite="lax",
        path="/",
    )


def _clear_session_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.session_cookie_name,
        httponly=True,
        secure=settings.https_only,
        samesite="lax",
        path="/",
    )


def _dev_adc_allowed(cfg: Settings, request: Request) -> bool:
    if not cfg.dev_adc_auth or cfg.https_only or os.environ.get("K_SERVICE"):
        return False
    client_host = request.client.host if request.client else ""
    return client_host in LOCALHOST_CLIENTS


def _require_same_origin(request: Request) -> None:
    sec_fetch_site = request.headers.get("sec-fetch-site")
    if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-site requests are not permitted",
        )
    origin = request.headers.get("origin")
    if origin:
        expected_origin = f"{request.url.scheme}://{request.url.netloc}"
        if origin != expected_origin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid request origin",
            )


def create_app(
    *,
    settings: Settings | None = None,
    session_store: SessionStore | None = None,
    agent_manager: AgentManager | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    store = session_store or SessionStore(ttl_seconds=cfg.session_ttl_seconds)
    manager = agent_manager or AgentManager(cfg)
    limiter = Limiter(key_func=get_remote_address)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        async def _reap_expired_sessions() -> None:
            while True:
                await asyncio.sleep(SESSION_CLEANUP_INTERVAL_SECONDS)
                for expired_id in store.pop_expired_sessions():
                    await manager.close_session(expired_id)

        cleanup_task = asyncio.create_task(_reap_expired_sessions())
        try:
            yield
        finally:
            cleanup_task.cancel()
            with suppress(asyncio.CancelledError):
                await cleanup_task
            await manager.close_all()

    app = FastAPI(
        title="Headless AGY + Managed BigQuery & Drive MCP",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.limiter = limiter
    app.state.settings = cfg
    app.state.session_store = store
    app.state.agent_manager = manager
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=()"
        )
        if cfg.https_only:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        if request.url.path.startswith(("/api/", "/auth/")):
            response.headers["Cache-Control"] = "no-store"
        return response

    def _require_session(request: Request) -> UserSession:
        session_id = request.cookies.get(cfg.session_cookie_name)
        session = store.get_session(session_id)
        if session is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
            )
        return session

    def _require_csrf(request: Request, session: UserSession) -> None:
        token = request.headers.get("X-CSRF-Token")
        if not store.verify_csrf(session, token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or missing CSRF token",
            )

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/auth/login")
    @limiter.limit("20/minute")
    async def auth_login(request: Request) -> RedirectResponse:
        if not cfg.oauth_configured:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    "Google OAuth 2.0 Web Client ID is not configured. "
                    "Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in .env."
                ),
            )
        state, code_challenge = store.create_oauth_state()
        authorize_url = build_google_authorize_url(
            cfg, state=state, code_challenge=code_challenge
        )
        return RedirectResponse(url=authorize_url, status_code=status.HTTP_302_FOUND)

    @app.get("/auth/callback")
    @limiter.limit("20/minute")
    async def auth_callback(
        request: Request,
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
    ) -> RedirectResponse:
        if error:
            logger.warning("OAuth callback returned error: %s", error)
            return RedirectResponse(
                url="/?auth_error=oauth_denied", status_code=status.HTTP_302_FOUND
            )
        if not code or not state:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing OAuth code or state",
            )
        code_verifier = store.consume_oauth_state(state)
        if not code_verifier:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or expired OAuth state",
            )
        try:
            email, access_token, expires_in, granted_scopes = (
                await exchange_code_for_tokens(
                    cfg, code=code, code_verifier=code_verifier
                )
            )
        except Exception:
            logger.exception("OAuth callback verification failed")
            return RedirectResponse(
                url="/?auth_error=oauth_failed", status_code=status.HTTP_302_FOUND
            )

        session = store.create_session(
            email=email,
            access_token=access_token,
            expires_in=expires_in,
            auth_mode="oauth",
            granted_scopes=granted_scopes,
        )
        resp = RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
        _set_session_cookie(resp, cfg, session.session_id)
        return resp

    @app.post("/auth/dev-adc")
    @limiter.limit("10/minute")
    async def auth_dev_adc(request: Request, response: Response) -> dict:
        if not _dev_adc_allowed(cfg, request):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not found",
            )
        _require_same_origin(request)
        try:
            email, access_token, expires_in, granted_scopes = (
                await mint_dev_adc_session_tokens(cfg)
            )
        except Exception:
            logger.exception("Local ADC authentication failed")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Local ADC authentication failed",
            ) from None

        session = store.create_session(
            email=email,
            access_token=access_token,
            expires_in=expires_in,
            auth_mode="dev_adc",
            granted_scopes=granted_scopes,
        )
        _set_session_cookie(response, cfg, session.session_id)
        drive_tools = resolve_drive_tools(cfg, session)
        return {
            "authenticated": True,
            "user_label": session.masked_email,
            "auth_mode": session.auth_mode,
            "csrf_token": session.csrf_token,
            "project": cfg.google_cloud_project,
            "agent": cfg.agy_agent,
            "model": cfg.llm_model,
            "drive_connected": bool(drive_tools),
            "drive_write_enabled": cfg.drive_mcp_enabled and session.has_drive_write,
            "mcp_tools": list(READONLY_BQ_TOOLS) + drive_tools,
        }

    @app.post("/auth/logout")
    @limiter.limit("20/minute")
    async def auth_logout(request: Request, response: Response) -> dict:
        session = _require_session(request)
        _require_csrf(request, session)
        await manager.close_session(session.session_id)
        store.delete_session(session.session_id)
        _clear_session_cookie(response, cfg)
        return {"authenticated": False}

    @app.get("/api/me")
    @limiter.limit("60/minute")
    async def api_me(request: Request) -> dict:
        session_id = request.cookies.get(cfg.session_cookie_name)
        session = store.get_session(session_id)
        dev_adc_available = _dev_adc_allowed(cfg, request)

        if session is None:
            return {
                "authenticated": False,
                "oauth_configured": cfg.oauth_configured,
                "dev_adc_available": dev_adc_available,
            }

        drive_tools = resolve_drive_tools(cfg, session)
        return {
            "authenticated": True,
            "user_label": session.masked_email,
            "auth_mode": session.auth_mode,
            "csrf_token": session.csrf_token,
            "oauth_configured": cfg.oauth_configured,
            "dev_adc_available": dev_adc_available,
            "project": cfg.google_cloud_project,
            "agent": cfg.agy_agent,
            "model": cfg.llm_model,
            "drive_connected": bool(drive_tools),
            "drive_write_enabled": cfg.drive_mcp_enabled and session.has_drive_write,
            "mcp_tools": list(READONLY_BQ_TOOLS) + drive_tools,
        }

    @app.post("/api/chat")
    @limiter.limit("20/minute")
    async def api_chat(request: Request, body: ChatRequest) -> StreamingResponse:
        session = _require_session(request)
        _require_csrf(request, session)
        prompt = body.message.strip()
        if not prompt:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Message must not be empty",
            )

        async def event_stream():
            try:
                async for chunk in manager.stream_chat(session, prompt):
                    payload = json.dumps({"type": "token", "text": chunk})
                    yield f"data: {payload}\n\n"
                yield f"data: {json.dumps({'type': 'done'})}\n\n"
            except Exception:
                logger.exception("Headless AGY chat error")
                err_payload = json.dumps(
                    {
                        "type": "error",
                        "message": "An error occurred while processing your request.",
                    }
                )
                yield f"data: {err_payload}\n\n"

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
            },
        )

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    return app


app = create_app()
