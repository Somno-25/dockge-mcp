"""Tests for Dockge-compatible StackManager operations and confirmation gates."""

from __future__ import annotations

import pytest

from dockge_mcp.config import Settings
from dockge_mcp.security import SecurityError
from dockge_mcp.stacks import StackManager


def test_list_and_get_stack_masks_env(test_settings: Settings, fake_docker) -> None:
    mgr = StackManager(test_settings, fake_docker)
    listed = mgr.list_stacks()
    names = [s["name"] for s in listed]
    assert names == ["demo", "dockge"]
    assert listed[0]["status"] == "running"
    assert listed[0]["has_env"] is True
    assert listed[1]["protected"] is True

    detail = mgr.get_stack("demo")
    assert "super-secret-value" not in (detail["env_masked"] or "")
    assert "API_KEY=***" in (detail["env_masked"] or "")
    assert detail["env_keys"] == ["API_KEY", "EMPTY_VAR"]


def test_read_stack_env_requires_confirmation(test_settings: Settings, fake_docker) -> None:
    mgr = StackManager(test_settings, fake_docker)

    preview = mgr.read_stack_env("demo", confirm=False)
    assert preview["status"] == "confirmation_required"
    assert "content" not in preview
    assert preview["env_keys"] == ["API_KEY", "EMPTY_VAR"]

    confirmed = mgr.read_stack_env("demo", confirm=True)
    assert confirmed["status"] == "ok"
    assert "super-secret-value" in confirmed["content"]


def test_save_stack_env_preview_backup_and_write(test_settings: Settings, fake_docker) -> None:
    mgr = StackManager(test_settings, fake_docker)
    new_env = "API_KEY=updated-secret\nNEW_FLAG=true\n"

    preview = mgr.save_stack_env("demo", new_env, confirm=False)
    assert preview["status"] == "confirmation_required"
    assert preview["key_diff"] == {
        "added": ["NEW_FLAG"],
        "modified": ["API_KEY"],
        "removed": ["EMPTY_VAR"],
        "unchanged": [],
    }
    # Original file untouched before confirmation
    assert "super-secret-value" in (test_settings.stacks_dir / "demo" / ".env").read_text()

    saved = mgr.save_stack_env("demo", new_env, confirm=True)
    assert saved["status"] == "saved"
    assert saved["backup_file"] is not None
    assert (test_settings.stacks_dir / "demo" / saved["backup_file"]).is_file()
    assert "NEW_FLAG=true" in (test_settings.stacks_dir / "demo" / ".env").read_text()


async def test_save_stack_validates_previews_and_backs_up(
    test_settings: Settings, fake_docker
) -> None:
    mgr = StackManager(test_settings, fake_docker)
    new_compose = "services:\n  web:\n    image: nginx:1.27-alpine\n"

    preview = await mgr.save_stack("demo", new_compose, confirm=False, validate_with_cli=False)
    assert preview["status"] == "confirmation_required"
    assert "nginx:1.27-alpine" in preview["diff_preview"]

    saved = await mgr.save_stack("demo", new_compose, confirm=True, validate_with_cli=False)
    assert saved["status"] == "saved"
    assert saved["backup_file"] is not None
    assert "nginx:1.27-alpine" in (test_settings.stacks_dir / "demo" / "compose.yaml").read_text()


async def test_protected_stack_blocks_overwrite_and_down(
    test_settings: Settings, fake_docker
) -> None:
    mgr = StackManager(test_settings, fake_docker)

    with pytest.raises(SecurityError):
        await mgr.save_stack(
            "dockge", "services:\n  x:\n    image: alpine\n", confirm=True, validate_with_cli=False
        )

    with pytest.raises(SecurityError):
        await mgr.stack_action("dockge", "down", confirm=True)

    # Restart on protected stack requires confirmation
    pending = await mgr.stack_action("dockge", "restart", confirm=False)
    assert pending["status"] == "confirmation_required"

    ok = await mgr.stack_action("dockge", "restart", confirm=True)
    assert ok["status"] == "ok"


async def test_stack_down_requires_confirmation(test_settings: Settings, fake_docker) -> None:
    mgr = StackManager(test_settings, fake_docker)

    pending = await mgr.stack_action("demo", "down", confirm=False)
    assert pending["status"] == "confirmation_required"
    assert len(fake_docker.compose_calls) == 0

    done = await mgr.stack_action("demo", "down", confirm=True)
    assert done["status"] == "ok"
    assert len(fake_docker.compose_calls) == 1
