# Authentication & Authorization Flow

This solution uses a **two-tier authentication model** backed by a FastAPI Backend-for-Frontend (BFF):

1. **Service Identity (Vertex AI ADC)** authenticates the BFF to the Vertex AI Interactions API to invoke the Headless Antigravity (AGY) managed agent and Gemini model.
2. **End-User Identity (Google OAuth 2.0 + PKCE)** authenticates the human user. Their OAuth access token stays strictly server-side and is passed through to Google's Managed BigQuery and Google Drive MCP servers so Google enforces the user's own IAM roles, Drive ACLs, and audit trail.

---

## 1. Two-Tier Identity Boundary

```mermaid
flowchart LR
    Browser["Browser (Front End)"]
    BFF["FastAPI BFF"]
    Vertex["Vertex AI Managed Agent\n(AGY + Gemini Model)"]
    BQ["Managed BigQuery MCP\nbigquery.googleapis.com/mcp"]
    Drive["Managed Drive MCP\ndrivemcp.googleapis.com/mcp/v1self"]

    Browser -->|"HttpOnly Session Cookie\n+ X-CSRF-Token"| BFF
    BFF -->|"Tier 1: Service ADC\n(Vertex AI IAM)"| Vertex
    Vertex -->|"Tier 2: End-User OAuth Bearer Token\n+ X-goog-user-project"| BQ
    Vertex -->|"Tier 2: End-User OAuth Bearer Token\n+ X-goog-user-project"| Drive
```

> The browser **never** receives or stores the Google OAuth access token. It only holds an opaque `HttpOnly` session cookie and a per-session CSRF token.

---

## 2. OAuth 2.0 Authorization Code + PKCE Sign-In

```mermaid
sequenceDiagram
    actor User
    participant Browser as Front End (Browser)
    participant BFF as FastAPI BFF
    participant Google as Google Auth Platform

    User->>Browser: Click "Sign in with Google"
    Browser->>BFF: GET /auth/login
    BFF->>BFF: Generate CSPRNG state + PKCE S256 verifier/challenge
    BFF-->>Browser: 302 Redirect to accounts.google.com/o/oauth2/v2/auth
    Browser->>Google: Authenticate & grant scopes (openid, email, profile, bigquery, drive.*)
    Google-->>Browser: 302 Redirect to /auth/callback?code=...&state=...
    Browser->>BFF: GET /auth/callback?code=...&state=...
    BFF->>BFF: Consume single-use state & retrieve code_verifier
    BFF->>Google: POST oauth2.googleapis.com/token (code + code_verifier + client_secret)
    Google-->>BFF: id_token + access_token + granted scopes + expires_in
    BFF->>BFF: Verify OIDC id_token signature, audience, email_verified, and optional ALLOWED_DOMAIN (hd)
    BFF->>BFF: Store UserSession server-side (access_token, csrf_token, granted_scopes, TTL)
    BFF-->>Browser: 302 Redirect to / + Set-Cookie (HttpOnly, SameSite=Lax)
    Browser->>BFF: GET /api/me (with session cookie)
    BFF-->>Browser: { authenticated: true, user_label (masked), csrf_token, drive_connected, ... }
```

### Requested OAuth Scopes

| Scope | Condition | Purpose |
| :--- | :--- | :--- |
| `openid`, `email`, `profile` | Always | Verify user identity via OIDC `id_token` |
| `https://www.googleapis.com/auth/bigquery` | Always | Read-only BigQuery MCP queries under user IAM |
| `https://www.googleapis.com/auth/drive.readonly` | `DRIVE_MCP_ENABLED=true` | Search, inspect, and read Google Drive files |
| `https://www.googleapis.com/auth/drive.file` | `DRIVE_MCP_ENABLED=true` | Create, copy, and update app-created Drive files |

If a user declines Drive scopes on the consent screen, the BFF reads the returned `granted_scopes` and automatically disables Drive MCP tools for that session while keeping BigQuery working.

---

## 3. Authenticated Chat & MCP Token Pass-Through

```mermaid
sequenceDiagram
    actor User
    participant Browser as Front End (Browser)
    participant BFF as FastAPI BFF
    participant AGY as Vertex AI Managed Agent (AGY + Model)
    participant MCP as Managed BigQuery / Drive MCP

    User->>Browser: Submit prompt
    Browser->>BFF: POST /api/chat (Cookie + X-CSRF-Token)
    BFF->>BFF: Validate session cookie & constant-time CSRF check
    BFF->>AGY: interactions.create() via Vertex AI ADC\n(agent, previous_interaction_id, environment_id,\nMCP headers: Bearer <user_access_token>, X-goog-user-project)
    AGY->>MCP: MCP tool call with end-user Bearer token
    MCP->>MCP: Enforce user's BigQuery IAM / Drive ACLs
    MCP-->>AGY: Tool results (or permission error)
    AGY-->>BFF: Streaming step.delta text chunks + interaction.completed
    BFF-->>Browser: text/event-stream (SSE token events)
    Browser-->>User: Render streamed response
```

---

## 4. Session Lifecycle & Security Controls

| Control | Implementation |
| :--- | :--- |
| **Session cookie** | `HttpOnly`, `SameSite=Lax`, `Path=/`. Uses `__Host-agy_session` with `Secure` and HSTS when `HTTPS_ONLY=true`. |
| **CSRF protection** | Per-session CSPRNG token returned by `/api/me`, verified via `hmac.compare_digest` on `X-CSRF-Token` for `POST /api/chat` and `POST /auth/logout`. |
| **Session TTL & cleanup** | Bounded to `min(SESSION_TTL_SECONDS, expires_in - 60)` (default 55 min). A background task reaps expired sessions every 60s and clears agent state. |
| **Logout** | `POST /auth/logout` deletes the server-side `UserSession`, clears the AGY session state, and expires the browser cookie. |
| **Domain restriction** | Optional `ALLOWED_DOMAIN` validates both the verified `email` suffix and the Google Workspace `hd` claim in the OIDC ID token. |
| **Response hardening** | Strict CSP (`default-src 'self'`, no `unsafe-inline`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` on `/api/*` and `/auth/*`, and IP rate limiting via `slowapi`. |
| **Local dev ADC fallback** | `DEV_ADC_AUTH=true` enables `POST /auth/dev-adc` **only** when `HTTPS_ONLY=false`, `K_SERVICE` is unset (not Cloud Run), and the client is `localhost`/`127.0.0.1`/`::1` with a same-origin request. Grants BigQuery scope only; never use in production. |
