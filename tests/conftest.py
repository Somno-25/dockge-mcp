"""Shared pytest fixtures for dockge-mcp tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from dockge_mcp.config import Settings
from dockge_mcp.docker_client import CommandResult, DockerService


class FakeDockerService(DockerService):
    """In-memory fake DockerService for deterministic unit tests."""

    def __init__(self) -> None:
        super().__init__(compose_timeout=30)
        self.containers_data: list[dict[str, Any]] = [
            {
                "name": "nginx-web-1",
                "short_id": "abc12345",
                "image": "nginx:alpine",
                "status": "running",
                "state": "running",
                "health": "healthy",
                "stack": "demo",
                "service": "web",
                "ports": ["8080->80/tcp"],
            },
            {
                "name": "dockge",
                "short_id": "def67890",
                "image": "louislam/dockge:latest",
                "status": "running",
                "state": "running",
                "health": None,
                "stack": "dockge",
                "service": "dockge",
                "ports": ["5001->5001/tcp"],
            },
        ]
        self.compose_calls: list[tuple[Path, Path, list[str], str | None]] = []
        self.dangling_images: list[dict[str, Any]] = [
            {
                "short_id": "sha256:111",
                "size_bytes": 1024 * 1024 * 50,
                "size_human": "50.00 MB",
                "created": "2026-12-01",
            }
        ]
        self.pruned = False
        self.actions: list[tuple[str, str]] = []

    def ping(self) -> bool:
        return True

    def list_containers(
        self,
        *,
        all_containers: bool = True,
        stack: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        result = list(self.containers_data)
        if stack:
            result = [c for c in result if c["stack"] == stack]
        if status:
            result = [c for c in result if c["status"] == status]
        return result

    def get_stack_container_counts(self) -> dict[str, dict[str, int]]:
        counts: dict[str, dict[str, int]] = {}
        for c in self.containers_data:
            stack = c.get("stack")
            if not stack:
                continue
            entry = counts.setdefault(stack, {"running": 0, "total": 0})
            entry["total"] += 1
            if c["status"] == "running":
                entry["running"] += 1
        return counts

    def get_container_stack(self, container_ref: str) -> str | None:
        for c in self.containers_data:
            if c["name"] == container_ref:
                return c["stack"]
        return None

    def container_action(self, container_ref: str, action: str) -> dict[str, Any]:
        self.actions.append((container_ref, action))
        return {
            "container": container_ref,
            "action": action,
            "status": "running" if action != "stop" else "exited",
        }

    def list_dangling_images(self) -> list[dict[str, Any]]:
        return list(self.dangling_images)

    def prune_dangling_images(self) -> dict[str, Any]:
        self.pruned = True
        return {
            "deleted_count": len(self.dangling_images),
            "space_reclaimed_bytes": 1024 * 1024 * 50,
            "space_reclaimed_human": "50.00 MB",
        }

    async def run_compose(
        self,
        stack_dir: Path,
        compose_file: Path,
        args: list[str],
        *,
        project_name: str | None = None,
    ) -> CommandResult:
        self.compose_calls.append((stack_dir, compose_file, list(args), project_name))
        return CommandResult(
            command=["docker", "compose", "-f", str(compose_file), *args],
            returncode=0,
            stdout="ok\n",
            stderr="",
        )


@pytest.fixture
def fake_docker() -> FakeDockerService:
    return FakeDockerService()


@pytest.fixture
def stacks_dir(tmp_path: Path) -> Path:
    root = tmp_path / "stacks"
    demo = root / "demo"
    demo.mkdir(parents=True)
    (demo / "compose.yaml").write_text(
        "services:\n  web:\n    image: nginx:alpine\n",
        encoding="utf-8",
    )
    (demo / ".env").write_text(
        "# Secret config\nAPI_KEY=super-secret-value\nEMPTY_VAR=\n",
        encoding="utf-8",
    )

    dockge = root / "dockge"
    dockge.mkdir(parents=True)
    (dockge / "compose.yaml").write_text(
        "services:\n  dockge:\n    image: louislam/dockge:latest\n",
        encoding="utf-8",
    )
    return root


@pytest.fixture
def test_settings(stacks_dir: Path) -> Settings:
    return Settings(
        api_token="test-secret-token-123",
        stacks_dir=stacks_dir,
        DOCKGE_MCP_PROTECTED_STACKS="dockge,dockge-mcp",
        allow_env_read=True,
        allow_env_write=True,
    )
