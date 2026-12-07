"""Tests for security utilities and BearerAuthMiddleware."""

from __future__ import annotations

from pathlib import Path

import pytest
from starlette.testclient import TestClient

from dockge_mcp.config import Settings
from dockge_mcp.security import (
    SecurityError,
    diff_env_keys,
    mask_container_env,
    mask_env_text,
    resolve_stack_dir,
    validate_stack_name,
)
from dockge_mcp.server import create_app


def test_validate_stack_name_rejects_traversal() -> None:
    assert validate_stack_name("my-app_1.0") == "my-app_1.0"
    for bad in ("", ".", "..", "../etc", "a/b", "a\\b", ".hidden"):
        with pytest.raises(SecurityError):
            validate_stack_name(bad)


def test_resolve_stack_dir_stays_inside_root(tmp_path: Path) -> None:
    root = tmp_path / "stacks"
    root.mkdir()
    resolved = resolve_stack_dir(root, "demo")
    assert resolved == (root / "demo").resolve()


def test_mask_env_text_preserves_comments_and_masks_values() -> None:
    raw = "# db config\nDB_PASS=secret123\nEMPTY=\nEXPORTED=foo=bar\n"
    masked = mask_env_text(raw)
    assert "secret123" not in masked
    assert "foo=bar" not in masked
    assert "DB_PASS=***" in masked
    assert "EMPTY=" in masked
    assert "# db config" in masked


def test_diff_env_keys_never_exposes_values() -> None:
    diff = diff_env_keys("A=1\nB=2\nC=3\n", "A=1\nB=changed\nD=new\n")
    assert diff == {
        "added": ["D"],
        "modified": ["B"],
        "removed": ["C"],
        "unchanged": ["A"],
    }


def test_mask_container_env() -> None:
    assert mask_container_env(["TOKEN=abc", "EMPTY=", "NO_EQUALS"]) == [
        "TOKEN=***",
        "EMPTY=",
        "NO_EQUALS",
    ]


def test_bearer_auth_middleware(test_settings: Settings, fake_docker) -> None:
    app = create_app(test_settings, docker_service=fake_docker)
    with TestClient(app) as client:
        # /health is public
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["docker_connected"] is True

        # /mcp without Authorization fails with 401
        unauth = client.post("/mcp", json={})
        assert unauth.status_code == 401
        assert (unauth.headers.get("www-authenticate") or "").startswith("Bearer")

        # /mcp with wrong token fails with 401
        wrong = client.post("/mcp", headers={"Authorization": "Bearer wrong-token"}, json={})
        assert wrong.status_code == 401

        # /mcp with valid Bearer token passes middleware (reaches MCP handler)
        authed = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {test_settings.api_token}",
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
        )
        assert authed.status_code == 200


def test_startup_refuses_empty_token_by_default(stacks_dir: Path) -> None:
    cfg = Settings(api_token="", stacks_dir=stacks_dir, allow_insecure_no_auth=False)
    with pytest.raises(ValueError, match="DOCKGE_MCP_API_TOKEN"):
        cfg.validate_startup()
