"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

READONLY_BQ_TOOLS: tuple[str, ...] = (
    "list_dataset_ids",
    "get_dataset_info",
    "list_table_ids",
    "get_table_info",
    "execute_sql_readonly",
    "get_query_results",
    "get_job",
)

BIGQUERY_MCP_URL = "https://bigquery.googleapis.com/mcp"
DRIVE_MCP_URL = "https://drivemcp.googleapis.com/mcp/v1self"

BIGQUERY_SCOPE = "https://www.googleapis.com/auth/bigquery"
DRIVE_READONLY_SCOPE = "https://www.googleapis.com/auth/drive.readonly"
DRIVE_FILE_SCOPE = "https://www.googleapis.com/auth/drive.file"

DRIVE_READONLY_TOOLS: tuple[str, ...] = (
    "search_files",
    "list_recent_files",
    "get_file_metadata",
    "read_file_content",
    "get_file_permissions",
    "get_shared_drive_metadata",
    "list_file_revisions",
)

DRIVE_FILE_WRITE_TOOLS: tuple[str, ...] = (
    "create_file",
    "copy_file",
    "update_file",
)


class Settings(BaseSettings):
    """Typed runtime settings for the Headless AGY BFF."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    google_cloud_project: str = Field(default="")
    google_cloud_location: str = Field(default="global")
    agy_agent: str = Field(default="antigravity-preview-05-2026")
    llm_model: str = Field(default="gemini-4-hydrogen")
    llm_location: str = Field(default="global")
    google_genai_use_vertexai: bool = Field(default=True)

    google_client_id: str = Field(default="")
    google_client_secret: str = Field(default="")
    oauth_redirect_uri: str = Field(default="http://127.0.0.1:8000/auth/callback")
    allowed_domain: str = Field(default="")

    session_ttl_seconds: int = Field(default=3300, ge=60, le=3600)
    https_only: bool = Field(default=False)
    drive_mcp_enabled: bool = Field(default=True)

    # Local-only development fallback. MUST be false in production.
    dev_adc_auth: bool = Field(default=False)

    @property
    def oauth_configured(self) -> bool:
        return bool(self.google_client_id and self.google_client_secret)

    @property
    def session_cookie_name(self) -> str:
        # __Host- requires Secure (HTTPS); use a plain cookie name on local HTTP dev.
        return "__Host-agy_session" if self.https_only else "agy_session"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
