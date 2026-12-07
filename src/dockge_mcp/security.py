"""Security utilities: Bearer auth middleware, path validation, and .env masking."""

from __future__ import annotations

import hmac
import re
from pathlib import Path
from typing import Any

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

STACK_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")


class SecurityError(ValueError):
    """Raised when a security or validation boundary is violated."""


def validate_stack_name(name: str) -> str:
    """Ensure a stack name is safe and cannot traverse outside stacks_dir."""
    cleaned = name.strip()
    if not cleaned or not STACK_NAME_RE.match(cleaned) or cleaned in {".", ".."}:
        raise SecurityError(
            f"Invalid stack name '{name}'. Must match {STACK_NAME_RE.pattern} "
            "with no path separators or traversal segments."
        )
    return cleaned


def resolve_stack_dir(stacks_dir: Path, name: str) -> Path:
    """Resolve stack directory safely inside stacks_dir."""
    safe_name = validate_stack_name(name)
    base = stacks_dir.resolve()
    target = (base / safe_name).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise SecurityError(f"Stack path escapes root directory: {name}") from exc
    if target == base:
        raise SecurityError("Stack path cannot be the stacks root directory.")
    return target


def parse_env_keys(env_text: str) -> dict[str, str]:
    """Parse key=value pairs from a .env file, ignoring comments and blank lines."""
    result: dict[str, str] = {}
    for line in env_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = ENV_LINE_RE.match(line)
        if match:
            key, value = match.group(1), match.group(2).strip()
            result[key] = value
    return result


def mask_env_text(env_text: str) -> str:
    """Return .env content with values redacted while preserving comments and keys."""
    masked_lines: list[str] = []
    for line in env_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            masked_lines.append(line)
            continue
        match = ENV_LINE_RE.match(line)
        if match:
            key = match.group(1)
            val = match.group(2).strip()
            masked_lines.append(f"{key}=***" if val else f"{key}=")
        else:
            masked_lines.append("# [unparsed line redacted]")
    return "\n".join(masked_lines)


def diff_env_keys(old_text: str, new_text: str) -> dict[str, list[str]]:
    """Compute a secret-safe diff of added, modified, removed, and unchanged keys."""
    old_map = parse_env_keys(old_text)
    new_map = parse_env_keys(new_text)
    old_keys = set(old_map)
    new_keys = set(new_map)

    added = sorted(new_keys - old_keys)
    removed = sorted(old_keys - new_keys)
    modified = sorted(k for k in (old_keys & new_keys) if old_map[k] != new_map[k])
    unchanged = sorted(k for k in (old_keys & new_keys) if old_map[k] == new_map[k])
    return {
        "added": added,
        "modified": modified,
        "removed": removed,
        "unchanged": unchanged,
    }


def mask_container_env(env_list: list[str] | None) -> list[str]:
    """Mask values in Docker inspect Env list (['KEY=VALUE', ...])."""
    if not env_list:
        return []
    masked: list[str] = []
    for item in env_list:
        if "=" in item:
            key, val = item.split("=", 1)
            masked.append(f"{key}=***" if val else f"{key}=")
        else:
            masked.append(item)
    return masked


class BearerAuthMiddleware(BaseHTTPMiddleware):
    """ASGI middleware enforcing Bearer auth (static API token or signed OAuth access token)."""

    def __init__(
        self,
        app: Any,
        token: str,
        *,
        allow_insecure_no_auth: bool = False,
        public_url: str = "",
        public_paths: frozenset[str] = frozenset({"/health"}),
        public_prefixes: tuple[str, ...] = ("/.well-known/", "/oauth/"),
    ) -> None:
        super().__init__(app)
        self._token = token
        self._allow_insecure = allow_insecure_no_auth
        self._public_url = public_url
        self._public_paths = public_paths
        self._public_prefixes = public_prefixes

    def _is_public(self, path: str) -> bool:
        if path in self._public_paths:
            return True
        return any(path.startswith(prefix) for prefix in self._public_prefixes)

    def _www_authenticate(self, request: Request) -> str:
        from dockge_mcp.oauth import get_public_base_url

        base = get_public_base_url(request, self._public_url)
        return f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"'

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.method == "OPTIONS" or self._is_public(request.url.path):
            return await call_next(request)

        if self._allow_insecure and not self._token:
            return await call_next(request)

        auth_header = request.headers.get("authorization", "")
        scheme, _, credentials = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not credentials:
            return JSONResponse(
                {"error": "Missing or invalid Authorization header. Expected: Bearer <token>"},
                status_code=401,
                headers={"WWW-Authenticate": self._www_authenticate(request)},
            )

        is_static_valid = hmac.compare_digest(
            credentials.encode("utf-8"), self._token.encode("utf-8")
        )
        if not is_static_valid:
            from dockge_mcp.oauth import verify_signed_token

            if verify_signed_token(self._token, credentials, expected_typ="access") is None:
                return JSONResponse(
                    {"error": "Invalid or expired bearer token."},
                    status_code=401,
                    headers={"WWW-Authenticate": self._www_authenticate(request)},
                )

        return await call_next(request)
