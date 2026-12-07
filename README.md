# dockge-mcp

A lightweight, **Dockge-compatible** Docker & Docker Compose [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server built with Python, FastMCP, Streamable HTTP, and `Authorization: Bearer` authentication.

Designed for self-hosters and homelab NAS setups: mount the exact same `/var/run/docker.sock` and `/opt/stacks` directory as Dockge—any Compose stack edited or deployed via MCP appears immediately in Dockge with zero sync overhead.

## Features

- **Dockge-native stack layout**: Directly manages `<STACKS_DIR>/<stack>/compose.yaml` (or `.yml` / `docker-compose.yaml`) and `.env`.
- **Streamable HTTP + Bearer Auth**: Serves `/mcp` protected by constant-time `Authorization: Bearer <token>` middleware, with an unauthenticated `/health` endpoint for Docker `HEALTHCHECK` and Uptime Kuma.
- **Confirmation gates for sensitive & destructive operations**:
  - `get_stack` masks `.env` values by default.
  - Plaintext `.env` reads (`read_stack_env`) and writes (`save_stack_env`) require a two-step preview + `confirm=true`.
  - `save_stack` validates YAML syntax + `docker compose config --quiet`, previews a unified diff, and creates timestamped `.bak` backups before overwriting.
  - `down`, container `stop`, and `prune_dangling_images` require `confirm=true`.
- **Self-protection guard**: `DOCKGE_MCP_PROTECTED_STACKS` prevents taking down or overwriting critical stacks (`dockge`, `dockge-enhanced`, `dockge-mcp` by default).
- **Safe subprocess execution**: Uses `asyncio.create_subprocess_exec` with argument lists (never `shell=True`) and strict path traversal validation.

## Quick Start (Docker Compose)

1. Generate a strong Bearer token:

```bash
openssl rand -hex 32
```

2. Create a `.env` file next to `compose.yaml`:

```env
DOCKGE_MCP_API_TOKEN=your-generated-hex-token
```

3. Adjust the stacks volume path in `compose.yaml` to match your host (for example `/volume1/Docker/dockge/stacks:/opt/stacks`), then start:

```bash
docker compose up -d --build
```

4. Verify health:

```bash
curl http://localhost:8080/health
```

## Connecting to MCP Clients

Expose port `8080` behind your HTTPS reverse proxy (e.g. Nginx Proxy Manager, Caddy, or Cloudflare Tunnel) and configure your MCP client:

- **Endpoint**: `https://your-domain.example/mcp`
- **Transport**: Streamable HTTP
- **Header**: `Authorization: Bearer <DOCKGE_MCP_API_TOKEN>`

## Available Tools

| Tool | Type | Confirmation | Description |
| --- | --- | --- | --- |
| `list_stacks` | Read-only | No | List all stacks in `STACKS_DIR` with running container counts |
| `get_stack` | Read-only | No | Read `compose.yaml`, masked `.env` keys, and container status |
| `read_stack_env` | Sensitive read | **Yes** (`confirm=true`) | Preview `.env` keys first, then read plaintext `.env` after confirmation |
| `save_stack_env` | Write | **Yes** (`confirm=true`) | Preview added/modified/removed keys, back up, and write `.env` (`0600`) |
| `save_stack` | Write | **Yes** (`confirm=true`) | Validate YAML + `docker compose config`, preview diff, back up, and save |
| `stack_action` | Lifecycle | On `down` / protected | Run `up`, `down`, `restart`, `pull`, `recreate`, or `ps` |
| `list_containers` | Read-only | No | List containers filtered by stack or status |
| `inspect_container` | Read-only | No | Inspect container mounts, networks, ports, health, and masked env |
| `container_logs` | Read-only | No | Tail container logs with configurable character cap |
| `container_action` | Lifecycle | On `stop` / protected | Start, stop, or restart a single container |
| `system_df` | Read-only | No | Summarize Docker disk usage (images, containers, volumes, build cache) |
| `prune_dangling_images` | Destructive | **Yes** (`confirm=true`) | Preview dangling images first, then prune unused layers |

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `DOCKGE_MCP_API_TOKEN` | *(required)* | Bearer token for `Authorization` header |
| `DOCKGE_MCP_STACKS_DIR` | `/opt/stacks` | Root folder containing Compose stack directories |
| `DOCKGE_MCP_HOST` | `0.0.0.0` | HTTP bind host |
| `DOCKGE_MCP_PORT` | `8080` | HTTP bind port |
| `DOCKGE_MCP_PROTECTED_STACKS` | `dockge,dockge-enhanced,dockge-mcp` | Comma-separated stacks blocked from `down` and overwrites |
| `DOCKGE_MCP_ALLOW_ENV_READ` | `true` | Toggle plaintext `.env` reading |
| `DOCKGE_MCP_ALLOW_ENV_WRITE` | `true` | Toggle `.env` writing |
| `DOCKGE_MCP_COMPOSE_TIMEOUT` | `300` | Timeout (seconds) for `docker compose` commands |
| `DOCKGE_MCP_MAX_LOG_CHARS` | `20000` | Max characters returned by `container_logs` |
| `DOCKGE_MCP_LOG_LEVEL` | `INFO` | Logging level |

## Local Development

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
ruff check src tests
pytest -v
```

## License

MIT
