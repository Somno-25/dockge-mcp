"""FastMCP server definition, tool registrations, and authenticated Starlette ASGI app."""

from __future__ import annotations

from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from dockge_mcp import __version__
from dockge_mcp.config import Settings
from dockge_mcp.docker_client import DockerService
from dockge_mcp.security import BearerAuthMiddleware, SecurityError
from dockge_mcp.stacks import StackManager


def build_mcp_server(
    settings: Settings,
    docker_service: DockerService | None = None,
    stack_manager: StackManager | None = None,
) -> FastMCP:
    """Create and configure the FastMCP server with all Docker & Dockge tools."""
    docker_svc = docker_service or DockerService(compose_timeout=settings.compose_timeout)
    stacks = stack_manager or StackManager(settings, docker_svc)

    allowed_hosts = settings.allowed_hosts
    transport_security = (
        TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=allowed_hosts,
        )
        if allowed_hosts
        else TransportSecuritySettings(enable_dns_rebinding_protection=False)
    )

    mcp = FastMCP(
        name="dockge-mcp",
        instructions=(
            "Dockge-compatible Docker & Compose management server. "
            "Always request explicit user confirmation before setting confirm=true on "
            "plaintext .env reads, file writes, stack down, container stop, or image prune."
        ),
        stateless_http=True,
        transport_security=transport_security,
    )

    @mcp.tool(
        annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
    )
    def list_stacks() -> dict[str, Any]:
        """List all Dockge/Compose stacks in STACKS_DIR along with running container counts."""
        items = stacks.list_stacks()
        return {
            "stacks_dir": str(settings.stacks_dir),
            "count": len(items),
            "stacks": items,
        }

    @mcp.tool(
        annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
    )
    def get_stack(name: str) -> dict[str, Any]:
        """Read a stack's compose.yaml, masked .env keys, and container status."""
        return stacks.get_stack(name)

    @mcp.tool(
        annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
    )
    def read_stack_env(name: str, confirm: bool = False) -> dict[str, Any]:
        """Read plaintext .env contents for a stack.

        First call with confirm=false to inspect key names, then ask the user for explicit
        confirmation before calling again with confirm=true.
        """
        return stacks.read_stack_env(name, confirm=confirm)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    def save_stack_env(name: str, content: str, confirm: bool = False) -> dict[str, Any]:
        """Create or update a stack's .env file (backs up existing .env before writing).

        First call with confirm=false to preview added/modified/removed keys, then ask the user
        to confirm before calling with confirm=true.
        """
        return stacks.save_stack_env(name, content, confirm=confirm)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def save_stack(
        name: str,
        compose_yaml: str,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Create or update a stack's compose.yaml with YAML & docker compose config validation.

        First call with confirm=false to validate and preview the diff, then ask the user
        to confirm before calling with confirm=true.
        """
        return await stacks.save_stack(name, compose_yaml, confirm=confirm)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            openWorldHint=False,
        ),
    )
    async def stack_action(
        name: str,
        action: Literal["up", "down", "restart", "pull", "recreate", "ps"],
        service: str | None = None,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Run a docker compose lifecycle command on a stack.

        Destructive actions ('down', or 'restart'/'recreate' on protected stacks) require
        confirm=true after obtaining user confirmation.
        """
        return await stacks.stack_action(name, action, service=service, confirm=confirm)

    @mcp.tool(
        annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
    )
    def list_containers(
        all_containers: bool = True,
        stack: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        """List Docker containers, optionally filtered by compose stack or status."""
        items = docker_svc.list_containers(
            all_containers=all_containers,
            stack=stack,
            status=status,
        )
        return {"count": len(items), "containers": items}

    @mcp.tool(
        annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
    )
    def inspect_container(container: str) -> dict[str, Any]:
        """Inspect a container's image, mounts, networks, ports, health, and masked env vars."""
        return docker_svc.inspect_container(container)

    @mcp.tool(
        annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
    )
    def container_logs(
        container: str,
        tail: int = 100,
        since: str | None = None,
        timestamps: bool = True,
    ) -> dict[str, Any]:
        """Fetch recent logs from a Docker container (output capped by DOCKGE_MCP_MAX_LOG_CHARS)."""
        return docker_svc.container_logs(
            container,
            tail=tail,
            since=since,
            timestamps=timestamps,
            max_chars=settings.max_log_chars,
        )

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            openWorldHint=False,
        ),
    )
    def container_action(
        container: str,
        action: Literal["start", "stop", "restart"],
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Start, stop, or restart a single Docker container.

        Stopping a container or restarting a protected stack's container requires confirm=true.
        """
        stack_name = docker_svc.get_container_stack(container)
        is_protected = bool(stack_name and settings.is_protected(stack_name))

        if is_protected and action == "stop":
            raise SecurityError(
                f"Container '{container}' belongs to protected stack '{stack_name}' "
                "and cannot be stopped via MCP."
            )

        if (action == "stop" or (is_protected and action == "restart")) and not confirm:
            return {
                "status": "confirmation_required",
                "container": container,
                "stack": stack_name,
                "action": action,
                "message": (
                    f"Action '{action}' on container '{container}' requires explicit confirmation. "
                    "Ask the user to confirm, then call container_action with confirm=true."
                ),
            }

        return docker_svc.container_action(container, action)

    @mcp.tool(
        annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
    )
    def system_df() -> dict[str, Any]:
        """Return Docker disk usage summary for images, containers, volumes, and build cache."""
        return docker_svc.system_df()

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            openWorldHint=False,
        ),
    )
    def prune_dangling_images(confirm: bool = False) -> dict[str, Any]:
        """Preview or prune unused dangling Docker images.

        Call with confirm=false first to preview reclaimable images, then confirm=true to prune.
        """
        if not confirm:
            dangling = docker_svc.list_dangling_images()
            total_bytes = sum(img["size_bytes"] for img in dangling)
            return {
                "status": "confirmation_required",
                "action": "prune_dangling_images",
                "dangling_count": len(dangling),
                "reclaimable_bytes": total_bytes,
                "images": dangling[:50],
                "message": (
                    f"Found {len(dangling)} dangling image(s). "
                    "Ask the user to confirm, then call prune_dangling_images with confirm=true."
                ),
            }

        return {
            "status": "pruned",
            **docker_svc.prune_dangling_images(),
        }

    return mcp


def create_app(
    settings: Settings | None = None,
    docker_service: DockerService | None = None,
) -> Starlette:
    """Build the full Starlette ASGI app with /mcp, /health, OAuth 2.1, and Bearer auth."""
    from dockge_mcp.oauth import OAuthProvider

    cfg = settings or Settings()
    cfg.validate_startup()

    docker_svc = docker_service or DockerService(compose_timeout=cfg.compose_timeout)
    mcp = build_mcp_server(cfg, docker_service=docker_svc)
    app = mcp.streamable_http_app()

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "service": "dockge-mcp",
                "version": __version__,
                "docker_connected": docker_svc.ping(),
                "stacks_dir": str(cfg.stacks_dir),
            }
        )

    app.add_route("/health", health, methods=["GET"])

    oauth = OAuthProvider(master_token=cfg.api_token, public_url=cfg.public_url)
    for route in oauth.routes():
        app.router.routes.append(route)

    app.add_middleware(
        BearerAuthMiddleware,
        token=cfg.api_token,
        allow_insecure_no_auth=cfg.allow_insecure_no_auth,
        public_url=cfg.public_url,
    )
    return app
