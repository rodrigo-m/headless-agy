# Headless AGY — Managed BigQuery & Google Drive MCP Web App

A thin web application backed by a FastAPI Backend-for-Frontend (BFF) and Vertex AI's **Headless Antigravity (AGY) Managed Agent**, connected to Google's **Managed BigQuery MCP** and **Managed Google Drive MCP** servers with end-user Google OAuth 2.0 pass-through.

Every BigQuery query and Google Drive operation executes with the signed-in user's own OAuth token, so Google enforces each user's IAM roles, Drive ACLs, and audit logs.

---

## Architecture

![Headless AGY Solution Architecture](docs/architecture.png)

| Component | Role |
| :--- | :--- |
| **Front End** (`static/`) | Thin HTML/CSS/JS chat UI communicating with the BFF using an `HttpOnly` session cookie, `X-CSRF-Token`, and Server-Sent Events (SSE) streaming. |
| **FastAPI BFF** (`app/`) | Handles Google OAuth 2.0 + PKCE login, stores the user's OAuth access token strictly server-side, and calls the Vertex AI Interactions API via `google-genai` using Application Default Credentials (ADC). |
| **Managed Agent** (Vertex AI Interactions API) | Hosted remote execution environment (`environment="remote"`) that persists multi-turn conversation state (`previous_interaction_id`, `environment_id`). |
| **AGY inside the Managed Agent** | Headless Antigravity agent (`antigravity-preview-05-2026`) running inside the managed agent runtime to orchestrate reasoning, multi-turn context, and remote MCP tool calls. |
| **Model** | `gemini-4-hydrogen` (Global multiregion on Vertex AI) powering AGY's reasoning and tool selection. |
| **Managed Remote MCP Servers** | `bigquery.googleapis.com/mcp` and `drivemcp.googleapis.com/mcp/v1self`, invoked with the end-user's OAuth `Bearer` token and `X-goog-user-project` header. |

### Authentication Flow

See **[docs/auth-flow.md](docs/auth-flow.md)** for sequence diagrams and details covering the two-tier identity boundary (Service ADC vs. End-User OAuth), OAuth 2.0 + PKCE sign-in, MCP token pass-through, and session security controls.

---

## Setup

### 1. Prerequisites

- Python 3.11+ and [`uv`](https://docs.astral.sh/uv/)
- Google Cloud CLI (`gcloud`) with Application Default Credentials configured for Vertex AI:
  ```bash
  gcloud auth application-default login
  gcloud auth application-default set-quota-project <YOUR_PROJECT_ID>
  ```
- A Google Cloud project with the following APIs enabled:
  ```bash
  gcloud services enable \
    aiplatform.googleapis.com \
    bigquery.googleapis.com \
    drive.googleapis.com \
    drivemcp.googleapis.com \
    --project <YOUR_PROJECT_ID>
  ```
  *(Omit `drive.googleapis.com` and `drivemcp.googleapis.com` if you set `DRIVE_MCP_ENABLED=false`.)*

### 2. Create the Google OAuth 2.0 Web Application Client (Manual)

You must create an OAuth 2.0 Web Application client manually in the Google Cloud Console:

1. Open **Google Cloud Console → Google Auth Platform**:
   - Under **Branding** / **Audience**, configure your OAuth consent screen (**Internal** for Google Workspace orgs, or **External** with test users).
   - Under **Data Access**, add the following scopes:
     - `openid`, `email`, `profile`
     - `https://www.googleapis.com/auth/bigquery`
     - `https://www.googleapis.com/auth/drive.readonly` *(required if `DRIVE_MCP_ENABLED=true`)*
     - `https://www.googleapis.com/auth/drive.file` *(required if `DRIVE_MCP_ENABLED=true`)*
2. Go to **Google Auth Platform → Clients → Create Client**:
   - **Application type**: `Web application`
   - **Authorized redirect URIs**:
     - Local development: `http://127.0.0.1:8000/auth/callback`
     - Deployed HTTPS service: `https://<your-service-host>/auth/callback`
   - **AI-powered agent setting** *(required for Drive MCP)*: Check **"Use this client for an AI-powered agent"** on the OAuth client.
3. Copy the generated **Client ID** and **Client Secret**.

### 3. Configure Environment Variables

Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

Key variables in `.env`:

| Variable | Description |
| :--- | :--- |
| `GOOGLE_CLOUD_PROJECT` | Your GCP project ID (used for Vertex AI and `X-goog-user-project`) |
| `AGY_AGENT` | Antigravity managed agent ID (default: `antigravity-preview-05-2026`) |
| `LLM_MODEL` | Gemini model (default: `gemini-4-hydrogen`) |
| `LLM_LOCATION` | Vertex AI location (default: `global`) |
| `GOOGLE_CLIENT_ID` | OAuth 2.0 Web Application Client ID from Step 2 |
| `GOOGLE_CLIENT_SECRET` | OAuth 2.0 Web Application Client Secret from Step 2 |
| `OAUTH_REDIRECT_URI` | Must exactly match an Authorized redirect URI (e.g., `http://127.0.0.1:8000/auth/callback`) |
| `ALLOWED_DOMAIN` | Optional Google Workspace domain restriction (leave blank to allow any Google account) |
| `DRIVE_MCP_ENABLED` | `true` to enable Managed Google Drive MCP; `false` for BigQuery only |
| `HTTPS_ONLY` | `false` for local HTTP; set `true` behind HTTPS to enable `__Host-` cookies, `Secure`, and HSTS |
| `DEV_ADC_AUTH` | Optional local-only fallback (`false` by default; **never** enable in production) |

### 4. Run Locally

```bash
uv sync
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) and click **Sign in with Google**.

### 5. Run Tests

```bash
uv run pytest
```

### 6. Container Deployment (e.g., Cloud Run)

A production `Dockerfile` is included (non-root user, port `8080`, proxy headers enabled). When deploying behind HTTPS:

- Set `HTTPS_ONLY=true` and `DEV_ADC_AUTH=false`.
- Set `OAUTH_REDIRECT_URI=https://<your-service-host>/auth/callback` and register that exact URI on your OAuth 2.0 Web Client.
- Grant the runtime service account Vertex AI access (`roles/aiplatform.user`) in `GOOGLE_CLOUD_PROJECT`.
- Pass `GOOGLE_CLIENT_SECRET` via Secret Manager rather than plaintext environment variables.
