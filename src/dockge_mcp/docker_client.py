"""Docker Engine SDK wrapper and safe async docker compose CLI runner."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import docker
from docker.errors import APIError, DockerException, NotFound

from dockge_mcp.security import mask_container_env


@dataclass(frozen=True)
class CommandResult:
    """Result of an executed docker compose CLI command."""

    command: list[str]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def format_bytes(num_bytes: int | float) -> str:
    """Format byte counts into human-readable units."""
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(value) < 1024.0 or unit == "TB":
            return f"{value:.2f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{value:.2f} TB"


class DockerService:
    """Encapsulates Docker Engine API calls and docker compose subprocess operations."""

    def __init__(self, compose_timeout: int = 300) -> None:
        self._compose_timeout = compose_timeout
        self._client: docker.DockerClient | None = None

    @property
    def client(self) -> docker.DockerClient:
        if self._client is None:
            self._client = docker.from_env()
        return self._client

    def ping(self) -> bool:
        try:
            return bool(self.client.ping())
        except DockerException:
            return False

    def list_containers(
        self,
        *,
        all_containers: bool = True,
        stack: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        filters: dict[str, Any] = {}
        if status:
            filters["status"] = status
        if stack:
            filters["label"] = f"com.docker.compose.project={stack}"

        containers = self.client.containers.list(all=all_containers, filters=filters or None)
        items: list[dict[str, Any]] = []
        for c in containers:
            labels = c.labels or {}
            ports = self._summarize_ports(c.attrs.get("NetworkSettings", {}).get("Ports") or {})
            items.append(
                {
                    "name": c.name,
                    "short_id": c.short_id,
                    "image": (
                        c.image.tags[0]
                        if c.image and c.image.tags
                        else c.attrs.get("Config", {}).get("Image", "")
                    ),
                    "status": c.status,
                    "state": c.attrs.get("State", {}).get("Status", c.status),
                    "health": (c.attrs.get("State", {}).get("Health") or {}).get("Status"),
                    "stack": labels.get("com.docker.compose.project"),
                    "service": labels.get("com.docker.compose.service"),
                    "ports": ports,
                }
            )
        items.sort(key=lambda x: (x["stack"] or "~", x["name"]))
        return items

    def get_stack_container_counts(self) -> dict[str, dict[str, int]]:
        """Map compose project name -> {'running': int, 'total': int}."""
        counts: dict[str, dict[str, int]] = {}
        try:
            containers = self.client.containers.list(all=True)
        except DockerException:
            return counts

        for c in containers:
            project = (c.labels or {}).get("com.docker.compose.project")
            if not project:
                continue
            entry = counts.setdefault(project, {"running": 0, "total": 0})
            entry["total"] += 1
            if c.status == "running":
                entry["running"] += 1
        return counts

    def inspect_container(self, container_ref: str) -> dict[str, Any]:
        c = self.client.containers.get(container_ref)
        attrs = c.attrs
        config = attrs.get("Config") or {}
        host_config = attrs.get("HostConfig") or {}
        state = attrs.get("State") or {}
        labels = config.get("Labels") or {}
        mounts = [
            {
                "type": m.get("Type"),
                "source": m.get("Source"),
                "destination": m.get("Destination"),
                "rw": m.get("RW"),
            }
            for m in (attrs.get("Mounts") or [])
        ]
        networks = list((attrs.get("NetworkSettings", {}).get("Networks") or {}).keys())

        return {
            "name": c.name,
            "short_id": c.short_id,
            "image": config.get("Image"),
            "status": c.status,
            "started_at": state.get("StartedAt"),
            "finished_at": state.get("FinishedAt"),
            "exit_code": state.get("ExitCode"),
            "health": (state.get("Health") or {}).get("Status"),
            "restart_policy": (host_config.get("RestartPolicy") or {}).get("Name"),
            "stack": labels.get("com.docker.compose.project"),
            "service": labels.get("com.docker.compose.service"),
            "ports": self._summarize_ports(attrs.get("NetworkSettings", {}).get("Ports") or {}),
            "networks": networks,
            "mounts": mounts,
            "env_masked": mask_container_env(config.get("Env")),
        }

    def container_logs(
        self,
        container_ref: str,
        *,
        tail: int = 100,
        since: str | None = None,
        timestamps: bool = True,
        max_chars: int = 20000,
    ) -> dict[str, Any]:
        c = self.client.containers.get(container_ref)
        kwargs: dict[str, Any] = {
            "tail": max(1, min(tail, 2000)),
            "timestamps": timestamps,
            "stdout": True,
            "stderr": True,
        }
        if since:
            kwargs["since"] = since
        raw = c.logs(**kwargs)
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
        truncated = False
        if len(text) > max_chars:
            text = text[-max_chars:]
            truncated = True
        return {
            "container": c.name,
            "tail": kwargs["tail"],
            "truncated": truncated,
            "logs": text,
        }

    def container_action(self, container_ref: str, action: str) -> dict[str, Any]:
        c = self.client.containers.get(container_ref)
        if action == "start":
            c.start()
        elif action == "stop":
            c.stop(timeout=30)
        elif action == "restart":
            c.restart(timeout=30)
        else:
            raise ValueError(f"Unsupported container action: {action}")
        c.reload()
        return {
            "container": c.name,
            "action": action,
            "status": c.status,
        }

    def get_container_stack(self, container_ref: str) -> str | None:
        try:
            c = self.client.containers.get(container_ref)
            return (c.labels or {}).get("com.docker.compose.project")
        except (NotFound, APIError, DockerException):
            return None

    def system_df(self) -> dict[str, Any]:
        df = self.client.df()
        images = df.get("Images") or []
        containers = df.get("Containers") or []
        volumes = df.get("Volumes") or []
        build_cache = df.get("BuildCache") or []

        image_size = sum(i.get("Size", 0) for i in images)
        dangling_images = [
            i
            for i in images
            if not (i.get("RepoTags") or []) or i.get("RepoTags") == ["<none>:<none>"]
        ]
        dangling_size = sum(i.get("Size", 0) for i in dangling_images)
        container_rw = sum(c.get("SizeRw", 0) for c in containers)
        volume_size = sum(
            (v.get("UsageData") or {}).get("Size", 0)
            for v in volumes
            if (v.get("UsageData") or {}).get("Size", 0) > 0
        )
        cache_size = sum(b.get("Size", 0) for b in build_cache)

        return {
            "images": {
                "count": len(images),
                "total_bytes": image_size,
                "total_human": format_bytes(image_size),
                "dangling_count": len(dangling_images),
                "dangling_bytes": dangling_size,
                "dangling_human": format_bytes(dangling_size),
            },
            "containers": {
                "count": len(containers),
                "writable_bytes": container_rw,
                "writable_human": format_bytes(container_rw),
            },
            "volumes": {
                "count": len(volumes),
                "total_bytes": volume_size,
                "total_human": format_bytes(volume_size),
            },
            "build_cache": {
                "count": len(build_cache),
                "total_bytes": cache_size,
                "total_human": format_bytes(cache_size),
            },
        }

    def list_dangling_images(self) -> list[dict[str, Any]]:
        images = self.client.images.list(filters={"dangling": True})
        return [
            {
                "short_id": img.short_id,
                "size_bytes": img.attrs.get("Size", 0),
                "size_human": format_bytes(img.attrs.get("Size", 0)),
                "created": img.attrs.get("Created"),
            }
            for img in images
        ]

    def prune_dangling_images(self) -> dict[str, Any]:
        result = self.client.images.prune(filters={"dangling": True})
        reclaimed = result.get("SpaceReclaimed", 0)
        deleted = result.get("ImagesDeleted") or []
        return {
            "deleted_count": len(deleted),
            "space_reclaimed_bytes": reclaimed,
            "space_reclaimed_human": format_bytes(reclaimed),
        }

    async def run_compose(
        self,
        stack_dir: Path,
        compose_file: Path,
        args: list[str],
        *,
        project_name: str | None = None,
    ) -> CommandResult:
        cmd = ["docker", "compose", "-f", str(compose_file)]
        if project_name:
            cmd.extend(["-p", project_name])
        cmd.extend(args)

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(stack_dir),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(),
                timeout=self._compose_timeout,
            )
        except TimeoutError:
            proc.kill()
            await proc.communicate()
            return CommandResult(
                command=cmd,
                returncode=124,
                stdout="",
                stderr=f"Command timed out after {self._compose_timeout}s",
            )

        return CommandResult(
            command=cmd,
            returncode=proc.returncode if proc.returncode is not None else 1,
            stdout=stdout_b.decode("utf-8", errors="replace"),
            stderr=stderr_b.decode("utf-8", errors="replace"),
        )

    @staticmethod
    def _summarize_ports(ports_dict: dict[str, Any]) -> list[str]:
        summary: list[str] = []
        for container_port, bindings in ports_dict.items():
            if not bindings:
                summary.append(container_port)
                continue
            for b in bindings:
                host_ip = b.get("HostIp", "")
                host_port = b.get("HostPort", "")
                prefix = f"{host_ip}:" if host_ip and host_ip not in {"0.0.0.0", "::"} else ""
                summary.append(f"{prefix}{host_port}->{container_port}")
        return summary
