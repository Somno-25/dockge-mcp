<div align="center">

# dockge-mcp

<p>An MCP server that manages Docker and Compose stacks in the same directory layout as <a href="https://github.com/louislam/dockge">Dockge</a>, over Streamable HTTP with Bearer or OAuth 2.1 auth.</p>

<p>
  <img src="https://img.shields.io/badge/Python-3.12%2B-171717?style=flat-square&labelColor=f2f2f2" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/MCP-Streamable%20HTTP-171717?style=flat-square&labelColor=f2f2f2" alt="MCP Streamable HTTP" />
  <img src="https://img.shields.io/badge/License-MIT-171717?style=flat-square&labelColor=f2f2f2" alt="MIT License" />
</p>

<p>
  <a href="#features">Features</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#connecting-a-client">Connecting a Client</a> ·
  <a href="#tools">Tools</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#development">Development</a>
</p>

</div>

> [!WARNING]
> This server mounts `/var/run/docker.sock`, which is equivalent to root access on the host. Only expose it through HTTPS, keep `DOCKGE_MCP_API_TOKEN` secret, and treat anyone holding the token as a host administrator.

## Features

- **Shares Dockge's stacks directory**: Reads and writes `<STACKS_DIR>/<stack>/compose.yaml` (also `compose.yml`, `docker-compose.yaml`, `docker-compose.yml`) and `.env`. Changes made through MCP show up in Dockge immediately, and vice versa.
- **Two auth modes on one endpoint**: Static `Authorization: Bearer <token>` for clients that support custom headers; built-in OAuth 2.1 (PKCE + Dynamic Client Registration) browser login for clients that only support OAuth.
- **Confirmation before risky actions**: Plaintext `.env` reads and writes, compose file overwrites, `down`, container `stop`, and image prune first return a preview and only run when called again with `confirm=true`.
- **Safe file writes**: `save_stack` checks YAML syntax and `docker compose config --quiet`, shows a unified diff, and keeps a timestamped `.bak` before writing. `.env` files are written with mode `0600`.
- **Protected stacks**: Stacks listed in `DOCKGE_MCP_PROTECTED_STACKS` (by default `dockge`, `dockge-enhanced`, `dockge-mcp`) cannot be taken down or overwritten; restarting them requires confirmation.
- **Secrets masked by default**: `get_stack` and `inspect_container` mask environment values.
- **Health endpoint**: Unauthenticated `GET /health` reports Docker connectivity, usable by Docker `HEALTHCHECK` or Uptime Kuma.

## Quick Start

1. Generate a token and put it in a `.env` file next to your `compose.yaml`:

   ```bash
   echo "DOCKGE_MCP_API_TOKEN=$(openssl rand -hex 32)" > .env
   ```

2. Create `compose.yaml`. Point the stacks volume at the **same host directory Dockge uses**:

   ```yaml
   services:
     dockge-mcp:
       image: ghcr.io/somno-25/dockge-mcp:latest   # linux/amd64 and linux/arm64
       container_name: dockge-mcp
       restart: unless-stopped
       ports:
         - "8080:8080"
       volumes:
         - /var/run/docker.sock:/var/run/docker.sock
         - /opt/stacks:/opt/stacks                  # e.g. /volume1/Docker/dockge/stacks:/opt/stacks
       environment:
         DOCKGE_MCP_API_TOKEN: ${DOCKGE_MCP_API_TOKEN:?Set DOCKGE_MCP_API_TOKEN in .env}
   ```

3. Start and check health:

   ```bash
   docker compose up -d
   curl http://localhost:8080/health
   ```

To build from source instead, clone this repo and use the bundled [compose.yaml](compose.yaml) with `docker compose up -d --build`.

## Connecting a Client

Put port `8080` behind an HTTPS reverse proxy (Nginx Proxy Manager, Caddy, Cloudflare Tunnel, etc.). The MCP endpoint is `https://<your-domain>/mcp` with the **Streamable HTTP** transport.

**Clients with custom headers** (Claude Code, Cursor, Gemini CLI, etc.):

```json
{
  "mcpServers": {
    "dockge": {
      "url": "https://<your-domain>/mcp",
      "headers": { "Authorization": "Bearer <DOCKGE_MCP_API_TOKEN>" }
    }
  }
}
```

**OAuth-only clients** (web connectors): add `https://<your-domain>/mcp` as the server URL. The client discovers the OAuth metadata automatically and opens a login page; enter `DOCKGE_MCP_API_TOKEN` as the password.

<details>
<summary>OAuth details</summary>

- Endpoints: `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, `/oauth/register`, `/oauth/authorize`, `/oauth/token`.
- Issued tokens are stateless HMAC-SHA256 tokens derived from `DOCKGE_MCP_API_TOKEN`, so they survive container restarts. Access tokens last 30 days, refresh tokens 90 days.
- Changing `DOCKGE_MCP_API_TOKEN` invalidates every issued OAuth token.
- If your proxy does not forward `X-Forwarded-Proto` / `X-Forwarded-Host`, set `DOCKGE_MCP_PUBLIC_URL=https://<your-domain>` so the metadata advertises the correct URLs.

</details>

## Tools

| Tool | Type | Confirmation | Description |
| :--- | :--- | :--- | :--- |
| `list_stacks` | Read | — | List stacks in `STACKS_DIR` with running container counts |
| `get_stack` | Read | — | Compose file, masked `.env`, and container status |
| `read_stack_env` | Sensitive read | `confirm=true` | Preview `.env` keys, then return plaintext |
| `save_stack_env` | Write | `confirm=true` | Preview added / changed / removed keys, back up, write `.env` |
| `save_stack` | Write | `confirm=true` | Validate, show diff, back up, save compose file |
| `stack_action` | Lifecycle | `down`; protected `restart` / `recreate` | `up`, `down`, `restart`, `pull`, `recreate`, `ps` |
| `list_containers` | Read | — | List containers, filter by stack or status |
| `inspect_container` | Read | — | Mounts, networks, ports, health, masked env |
| `container_logs` | Read | — | Tail logs, capped by `DOCKGE_MCP_MAX_LOG_CHARS` |
| `container_action` | Lifecycle | `stop`; protected `restart` | `start`, `stop`, `restart` a single container |
| `system_df` | Read | — | Disk usage of images, containers, volumes, build cache |
| `prune_dangling_images` | Destructive | `confirm=true` | Preview, then remove dangling images |

## Configuration

All settings are environment variables (also read from `.env` in the working directory).

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DOCKGE_MCP_API_TOKEN` | *(required)* | Bearer token and OAuth login password. The server refuses to start without it |
| `DOCKGE_MCP_STACKS_DIR` | `/opt/stacks` | Root directory of Compose stacks |
| `DOCKGE_MCP_PROTECTED_STACKS` | `dockge,dockge-enhanced,dockge-mcp` | Comma-separated stacks that cannot be taken down or overwritten |
| `DOCKGE_MCP_PUBLIC_URL` | *(auto)* | External base URL for OAuth metadata |
| `DOCKGE_MCP_ALLOW_ENV_READ` | `true` | Allow plaintext `.env` reads (still requires `confirm=true`) |
| `DOCKGE_MCP_ALLOW_ENV_WRITE` | `true` | Allow `.env` writes (still requires `confirm=true`) |

<details>
<summary>Advanced settings</summary>

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DOCKGE_MCP_HOST` | `0.0.0.0` | Bind host |
| `DOCKGE_MCP_PORT` | `8080` | Bind port |
| `DOCKGE_MCP_ALLOWED_HOSTS` | *(empty)* | Comma-separated allowed `Host` headers; enables DNS rebinding protection when set |
| `DOCKGE_MCP_COMPOSE_TIMEOUT` | `300` | Timeout for `docker compose` commands, 10–3600 seconds |
| `DOCKGE_MCP_MAX_LOG_CHARS` | `20000` | Max characters returned by `container_logs`, 1000–200000 |
| `DOCKGE_MCP_LOG_LEVEL` | `INFO` | `DEBUG` / `INFO` / `WARNING` / `ERROR` |
| `DOCKGE_MCP_ALLOW_INSECURE_NO_AUTH` | `false` | Start without a token. **Local testing only** |

</details>

## Development

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
ruff check src tests
pytest -v
```

CI runs ruff and pytest on every push and pull request to `main`; [docker-publish.yml](.github/workflows/docker-publish.yml) builds the multi-arch image and pushes it to GHCR on `main` and `v*.*.*` tags.

## Project Structure

| Path | Purpose |
| :--- | :--- |
| `src/dockge_mcp/server.py` | MCP tool definitions and Starlette app (`/mcp`, `/health`) |
| `src/dockge_mcp/stacks.py` | Stack discovery, compose / `.env` read-write, backups, compose lifecycle |
| `src/dockge_mcp/docker_client.py` | Docker SDK wrapper and `docker compose` subprocess runner |
| `src/dockge_mcp/security.py` | Stack name / path validation, env masking, Bearer auth middleware |
| `src/dockge_mcp/oauth.py` | OAuth 2.1 metadata, client registration, login page, token issuing |
| `src/dockge_mcp/config.py` | Environment-based settings |
| `tests/` | pytest suite for security helpers, stack operations, and tools |

## License

[MIT](LICENSE)
