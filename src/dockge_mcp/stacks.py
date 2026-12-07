"""Dockge-compatible Compose stack discovery, validation, backup, and file operations."""

from __future__ import annotations

import difflib
import os
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from dockge_mcp.config import Settings
from dockge_mcp.docker_client import DockerService
from dockge_mcp.security import (
    SecurityError,
    diff_env_keys,
    mask_env_text,
    parse_env_keys,
    resolve_stack_dir,
    validate_stack_name,
)

COMPOSE_FILENAMES = (
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
)


def find_compose_file(stack_dir: Path) -> Path | None:
    """Return the first standard Compose file found in stack_dir, matching Dockge order."""
    for filename in COMPOSE_FILENAMES:
        candidate = stack_dir / filename
        if candidate.is_file():
            return candidate
    return None


def _atomic_write(path: Path, content: str, *, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        if mode is not None:
            os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _backup_file(path: Path) -> Path | None:
    if not path.is_file():
        return None
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    backup = path.with_name(f"{path.name}.bak.{stamp}")
    shutil.copy2(path, backup)
    return backup


def validate_compose_yaml_syntax(compose_yaml: str) -> dict[str, Any]:
    """Validate basic YAML syntax and structure for a Compose file."""
    try:
        parsed = yaml.safe_load(compose_yaml)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML syntax: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError("Compose file must be a YAML mapping at the top level.")
    if (
        "services" not in parsed
        or not isinstance(parsed["services"], dict)
        or not parsed["services"]
    ):
        raise ValueError("Compose file must define a non-empty 'services' mapping.")
    return parsed


class StackManager:
    """Manages Dockge-compatible stack directories under Settings.stacks_dir."""

    def __init__(self, settings: Settings, docker_service: DockerService) -> None:
        self._settings = settings
        self._docker = docker_service

    def list_stacks(self) -> list[dict[str, Any]]:
        root = self._settings.stacks_dir
        if not root.exists():
            return []

        counts = self._docker.get_stack_container_counts()
        stacks: list[dict[str, Any]] = []
        for entry in sorted(root.iterdir(), key=lambda p: p.name.lower()):
            if not entry.is_dir() or entry.name.startswith("."):
                continue
            compose_file = find_compose_file(entry)
            if compose_file is None:
                continue
            env_file = entry / ".env"
            c_info = counts.get(entry.name, {"running": 0, "total": 0})
            if c_info["total"] == 0:
                status = "stopped"
            elif c_info["running"] == c_info["total"]:
                status = "running"
            elif c_info["running"] > 0:
                status = "partial"
            else:
                status = "exited"

            stacks.append(
                {
                    "name": entry.name,
                    "compose_file": compose_file.name,
                    "has_env": env_file.is_file(),
                    "protected": self._settings.is_protected(entry.name),
                    "status": status,
                    "running_containers": c_info["running"],
                    "total_containers": c_info["total"],
                }
            )
        return stacks

    def get_stack(self, name: str) -> dict[str, Any]:
        safe_name = validate_stack_name(name)
        stack_dir = resolve_stack_dir(self._settings.stacks_dir, safe_name)
        if not stack_dir.is_dir():
            raise FileNotFoundError(f"Stack '{safe_name}' does not exist.")

        compose_file = find_compose_file(stack_dir)
        if compose_file is None:
            raise FileNotFoundError(f"No compose file found in stack '{safe_name}'.")

        compose_text = compose_file.read_text(encoding="utf-8")
        env_file = stack_dir / ".env"
        env_masked: str | None = None
        env_keys: list[str] = []
        if env_file.is_file():
            raw_env = env_file.read_text(encoding="utf-8")
            env_masked = mask_env_text(raw_env)
            env_keys = sorted(parse_env_keys(raw_env).keys())

        containers = self._docker.list_containers(all_containers=True, stack=safe_name)
        return {
            "name": safe_name,
            "compose_file": compose_file.name,
            "protected": self._settings.is_protected(safe_name),
            "compose_yaml": compose_text,
            "has_env": env_file.is_file(),
            "env_keys": env_keys,
            "env_masked": env_masked,
            "containers": containers,
        }

    def read_stack_env(self, name: str, *, confirm: bool = False) -> dict[str, Any]:
        if not self._settings.allow_env_read:
            raise SecurityError(
                "Reading plaintext .env files is disabled by DOCKGE_MCP_ALLOW_ENV_READ=false."
            )

        safe_name = validate_stack_name(name)
        stack_dir = resolve_stack_dir(self._settings.stacks_dir, safe_name)
        env_file = stack_dir / ".env"
        if not env_file.is_file():
            raise FileNotFoundError(f"Stack '{safe_name}' has no .env file.")

        raw_env = env_file.read_text(encoding="utf-8")
        keys = sorted(parse_env_keys(raw_env).keys())

        if not confirm:
            return {
                "status": "confirmation_required",
                "stack": safe_name,
                "action": "read_stack_env",
                "env_keys": keys,
                "key_count": len(keys),
                "message": (
                    f"Reading plaintext .env for stack '{safe_name}' will expose {len(keys)} "
                    "environment variable value(s) in the conversation context. "
                    "Ask the user to confirm, then call read_stack_env again with confirm=true."
                ),
            }

        return {
            "status": "ok",
            "stack": safe_name,
            "env_keys": keys,
            "content": raw_env,
        }

    def save_stack_env(self, name: str, content: str, *, confirm: bool = False) -> dict[str, Any]:
        if not self._settings.allow_env_write:
            raise SecurityError(
                "Writing .env files is disabled by DOCKGE_MCP_ALLOW_ENV_WRITE=false."
            )

        safe_name = validate_stack_name(name)
        if self._settings.is_protected(safe_name):
            raise SecurityError(f"Stack '{safe_name}' is protected and cannot be modified via MCP.")

        stack_dir = resolve_stack_dir(self._settings.stacks_dir, safe_name)
        if not stack_dir.is_dir():
            raise FileNotFoundError(
                f"Stack directory '{safe_name}' does not exist. "
                "Create the stack with save_stack first."
            )

        env_file = stack_dir / ".env"
        existing = env_file.read_text(encoding="utf-8") if env_file.is_file() else ""
        key_diff = diff_env_keys(existing, content)

        if not confirm:
            return {
                "status": "confirmation_required",
                "stack": safe_name,
                "action": "save_stack_env",
                "existed": env_file.is_file(),
                "key_diff": key_diff,
                "message": (
                    f"Preview generated for updating .env in stack '{safe_name}'. "
                    "Review added/modified/removed keys with the user, "
                    "then call save_stack_env with confirm=true."
                ),
            }

        backup = _backup_file(env_file)
        normalized = content if content.endswith("\n") or not content else f"{content}\n"
        _atomic_write(env_file, normalized, mode=0o600)
        return {
            "status": "saved",
            "stack": safe_name,
            "backup_file": backup.name if backup else None,
            "key_diff": key_diff,
        }

    async def save_stack(
        self,
        name: str,
        compose_yaml: str,
        *,
        confirm: bool = False,
        validate_with_cli: bool = True,
    ) -> dict[str, Any]:
        safe_name = validate_stack_name(name)
        if self._settings.is_protected(safe_name):
            raise SecurityError(
                f"Stack '{safe_name}' is protected and cannot be overwritten via MCP."
            )

        validate_compose_yaml_syntax(compose_yaml)

        stack_dir = resolve_stack_dir(self._settings.stacks_dir, safe_name)
        existing_file = find_compose_file(stack_dir) if stack_dir.is_dir() else None
        target_file = existing_file or (stack_dir / "compose.yaml")
        existing_text = existing_file.read_text(encoding="utf-8") if existing_file else ""
        normalized = compose_yaml if compose_yaml.endswith("\n") else f"{compose_yaml}\n"

        cli_validation = "skipped"
        if validate_with_cli and shutil.which("docker"):
            with tempfile.NamedTemporaryFile(
                mode="w",
                suffix=".yaml",
                encoding="utf-8",
                dir=str(stack_dir) if stack_dir.is_dir() else None,
                delete=False,
            ) as tmp:
                tmp.write(normalized)
                tmp_path = Path(tmp.name)
            try:
                check_dir = stack_dir if stack_dir.is_dir() else tmp_path.parent
                res = await self._docker.run_compose(
                    check_dir, tmp_path, ["config", "--quiet"], project_name=safe_name
                )
                if not res.ok:
                    raise ValueError(
                        f"docker compose config failed: {res.stderr.strip() or res.stdout.strip()}"
                    )
                cli_validation = "passed"
            finally:
                if tmp_path.exists():
                    tmp_path.unlink()

        diff_lines = list(
            difflib.unified_diff(
                existing_text.splitlines(),
                normalized.splitlines(),
                fromfile=f"{safe_name}/{target_file.name} (current)",
                tofile=f"{safe_name}/{target_file.name} (proposed)",
                lineterm="",
            )
        )
        diff_preview = "\n".join(diff_lines[:200])

        if not confirm:
            return {
                "status": "confirmation_required",
                "stack": safe_name,
                "action": "save_stack",
                "is_new_stack": existing_file is None,
                "target_file": target_file.name,
                "yaml_validation": "passed",
                "compose_cli_validation": cli_validation,
                "diff_preview": diff_preview or "(no changes)",
                "message": (
                    f"Compose YAML validated for stack '{safe_name}'. "
                    "Review the diff with the user, then call save_stack again with confirm=true."
                ),
            }

        stack_dir.mkdir(parents=True, exist_ok=True)
        backup = _backup_file(target_file)
        _atomic_write(target_file, normalized)
        return {
            "status": "saved",
            "stack": safe_name,
            "target_file": target_file.name,
            "backup_file": backup.name if backup else None,
            "compose_cli_validation": cli_validation,
        }

    async def stack_action(
        self,
        name: str,
        action: str,
        *,
        service: str | None = None,
        confirm: bool = False,
    ) -> dict[str, Any]:
        safe_name = validate_stack_name(name)
        valid_actions = {"up", "down", "restart", "pull", "recreate", "ps"}
        if action not in valid_actions:
            raise ValueError(
                f"Unsupported stack action '{action}'. Choose from: {sorted(valid_actions)}"
            )

        is_protected = self._settings.is_protected(safe_name)
        if is_protected and action == "down":
            raise SecurityError(
                f"Stack '{safe_name}' is protected and cannot be taken down via MCP."
            )

        needs_confirm = action == "down" or (is_protected and action in {"restart", "recreate"})
        if needs_confirm and not confirm:
            return {
                "status": "confirmation_required",
                "stack": safe_name,
                "action": action,
                "service": service,
                "protected": is_protected,
                "message": (
                    f"Action '{action}' on stack '{safe_name}' requires user confirmation. "
                    "Re-run stack_action with confirm=true after confirming with the user."
                ),
            }

        stack_dir = resolve_stack_dir(self._settings.stacks_dir, safe_name)
        if not stack_dir.is_dir():
            raise FileNotFoundError(f"Stack '{safe_name}' does not exist.")
        compose_file = find_compose_file(stack_dir)
        if compose_file is None:
            raise FileNotFoundError(f"No compose file found in stack '{safe_name}'.")

        cmd_map: dict[str, list[str]] = {
            "up": ["up", "-d", "--remove-orphans"],
            "down": ["down"],
            "restart": ["restart"],
            "pull": ["pull"],
            "recreate": ["up", "-d", "--force-recreate", "--remove-orphans"],
            "ps": ["ps"],
        }
        args = list(cmd_map[action])
        if service and action != "down":
            args.append(service.strip())

        result = await self._docker.run_compose(
            stack_dir, compose_file, args, project_name=safe_name
        )
        return {
            "status": "ok" if result.ok else "error",
            "stack": safe_name,
            "action": action,
            "service": service,
            "returncode": result.returncode,
            "stdout": result.stdout.strip(),
            "stderr": result.stderr.strip(),
        }
