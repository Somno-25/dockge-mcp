"""Application configuration loaded from environment variables."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for dockge-mcp."""

    model_config = SettingsConfigDict(
        env_prefix="DOCKGE_MCP_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    api_token: str = Field(
        default="",
        description="Bearer token required in Authorization header.",
    )
    allow_insecure_no_auth: bool = Field(
        default=False,
        description="Explicit opt-in to disable Bearer auth (for local testing only).",
    )
    stacks_dir: Path = Field(
        default=Path("/opt/stacks"),
        description="Root directory containing Dockge/Compose stack folders.",
    )
    host: str = Field(default="0.0.0.0")
    port: int = Field(default=8080, ge=1, le=65535)
    protected_stacks_raw: str = Field(
        default="dockge,dockge-enhanced,dockge-mcp",
        alias="DOCKGE_MCP_PROTECTED_STACKS",
        description="Comma-separated stack names protected from destructive operations.",
    )
    allowed_hosts_raw: str = Field(
        default="",
        alias="DOCKGE_MCP_ALLOWED_HOSTS",
        description=(
            "Optional comma-separated allowed Host headers "
            "(empty disables host check for reverse proxies)."
        ),
    )
    public_url: str = Field(
        default="",
        description=(
            "Optional external base URL for OAuth metadata "
            "(auto-detected from forwarded headers if empty)."
        ),
    )
    allow_env_read: bool = Field(
        default=True,
        description="Allow reading plaintext .env files when explicitly confirmed.",
    )
    allow_env_write: bool = Field(
        default=True,
        description="Allow writing .env files when explicitly confirmed.",
    )
    compose_timeout: int = Field(
        default=300,
        ge=10,
        le=3600,
        description="Timeout in seconds for docker compose commands.",
    )
    max_log_chars: int = Field(
        default=20000,
        ge=1000,
        le=200000,
        description="Maximum character count returned by container_logs.",
    )
    log_level: str = Field(default="INFO")

    @field_validator("log_level")
    @classmethod
    def normalize_log_level(cls, value: str) -> str:
        return value.strip().upper()

    @property
    def protected_stacks(self) -> frozenset[str]:
        return frozenset(
            item.strip().lower() for item in self.protected_stacks_raw.split(",") if item.strip()
        )

    @property
    def allowed_hosts(self) -> list[str]:
        return [item.strip() for item in self.allowed_hosts_raw.split(",") if item.strip()]

    def is_protected(self, stack_name: str) -> bool:
        return stack_name.strip().lower() in self.protected_stacks

    def validate_startup(self) -> None:
        if not self.api_token.strip() and not self.allow_insecure_no_auth:
            raise ValueError(
                "DOCKGE_MCP_API_TOKEN must be set. "
                "Refusing to start an unauthenticated Docker control server "
                "(set DOCKGE_MCP_ALLOW_INSECURE_NO_AUTH=true only for local testing)."
            )
