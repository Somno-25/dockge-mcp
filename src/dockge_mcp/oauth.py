"""Built-in OAuth 2.1 (PKCE + Dynamic Client Registration) for MCP browser redirect login.

Allows web MCP clients (such as Gemini Connected Apps) to authenticate via a standard
OAuth redirect page using DOCKGE_MCP_API_TOKEN as the master password, issuing stateless
HMAC-signed Bearer access & refresh tokens that survive container restarts.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlparse

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

ACCESS_TOKEN_TTL_SECONDS = 30 * 24 * 3600  # 30 days
REFRESH_TOKEN_TTL_SECONDS = 90 * 24 * 3600  # 90 days
AUTH_CODE_TTL_SECONDS = 300  # 5 minutes
MAX_REGISTERED_CLIENTS = 256
_BLOCKED_REDIRECT_SCHEMES = frozenset({"javascript", "data", "vbscript"})


def _is_valid_redirect_uri(uri: Any) -> bool:
    """Validate a redirect URI registered via Dynamic Client Registration."""
    if not isinstance(uri, str) or not uri:
        return False
    if any(ch.isspace() or ord(ch) < 0x20 for ch in uri):
        return False
    parsed = urlparse(uri)
    scheme = parsed.scheme.lower()
    if not scheme or scheme in _BLOCKED_REDIRECT_SCHEMES or parsed.fragment:
        return False
    return not (scheme in {"http", "https"} and not parsed.netloc)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _derive_signing_key(master_token: str) -> bytes:
    return hashlib.sha256(f"dockge-mcp-oauth-v1:{master_token}".encode()).digest()


def sign_token(master_token: str, payload: dict[str, Any]) -> str:
    """Create a compact, stateless HMAC-SHA256 signed token."""
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body = _b64url_encode(raw)
    sig = hmac.new(_derive_signing_key(master_token), body.encode("ascii"), hashlib.sha256).digest()
    return f"dmcp.{body}.{_b64url_encode(sig)}"


def verify_signed_token(
    master_token: str,
    token: str,
    *,
    expected_typ: str = "access",
) -> dict[str, Any] | None:
    """Verify an HMAC-signed OAuth token and check expiry + token type."""
    if not master_token or not token.startswith("dmcp."):
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    _, body, sig_b64 = parts
    expected_sig = _b64url_encode(
        hmac.new(_derive_signing_key(master_token), body.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig_b64, expected_sig):
        return None
    try:
        payload = json.loads(_b64url_decode(body).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("typ") != expected_typ:
        return None
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or time.time() > exp:
        return None
    return payload


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    """Verify PKCE S256 code_verifier against stored code_challenge."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    computed = _b64url_encode(digest)
    return hmac.compare_digest(computed, code_challenge)


def get_public_base_url(request: Request, configured_public_url: str = "") -> str:
    """Determine the external base URL (respecting DOCKGE_MCP_PUBLIC_URL and reverse proxies)."""
    if configured_public_url.strip():
        return configured_public_url.strip().rstrip("/")
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip()
    if not proto:
        proto = request.url.scheme
    host = request.headers.get("x-forwarded-host", "").split(",")[0].strip()
    if not host:
        host = request.headers.get("host", "").strip() or request.url.netloc
    return f"{proto}://{host}".rstrip("/")


@dataclass
class _AuthCodeRecord:
    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    scope: str
    expires_at: float


class OAuthProvider:
    """Self-contained OAuth 2.1 Authorization Server for single-owner NAS MCP deployments."""

    def __init__(self, master_token: str, public_url: str = "") -> None:
        self._master_token = master_token
        self._public_url = public_url
        self._clients: dict[str, dict[str, Any]] = {}
        self._codes: dict[str, _AuthCodeRecord] = {}

    def _base_url(self, request: Request) -> str:
        return get_public_base_url(request, self._public_url)

    def _prune_expired_codes(self) -> None:
        now = time.time()
        expired = [k for k, v in self._codes.items() if v.expires_at < now]
        for k in expired:
            del self._codes[k]

    async def protected_resource_metadata(self, request: Request) -> JSONResponse:
        base = self._base_url(request)
        return JSONResponse(
            {
                "resource": f"{base}/mcp",
                "authorization_servers": [base],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["mcp:tools"],
            }
        )

    async def authorization_server_metadata(self, request: Request) -> JSONResponse:
        base = self._base_url(request)
        return JSONResponse(
            {
                "issuer": base,
                "authorization_endpoint": f"{base}/oauth/authorize",
                "token_endpoint": f"{base}/oauth/token",
                "registration_endpoint": f"{base}/oauth/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": [
                    "none",
                    "client_secret_post",
                    "client_secret_basic",
                ],
                "scopes_supported": ["mcp:tools"],
            }
        )

    async def register_client(self, request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)

        redirect_uris = body.get("redirect_uris")
        if (
            not isinstance(redirect_uris, list)
            or not redirect_uris
            or not all(_is_valid_redirect_uri(u) for u in redirect_uris)
        ):
            return JSONResponse(
                {
                    "error": "invalid_redirect_uri",
                    "error_description": "redirect_uris must be a non-empty list of valid URIs",
                },
                status_code=400,
            )

        client_id = f"dockge-mcp-{secrets.token_urlsafe(16)}"
        client_name = str(body.get("client_name") or "MCP Client")
        record = {
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uris": list(redirect_uris),
            "grant_types": body.get("grant_types") or ["authorization_code", "refresh_token"],
            "response_types": body.get("response_types") or ["code"],
            "token_endpoint_auth_method": body.get("token_endpoint_auth_method") or "none",
            "client_id_issued_at": int(time.time()),
        }
        if len(self._clients) >= MAX_REGISTERED_CLIENTS:
            del self._clients[next(iter(self._clients))]
        self._clients[client_id] = record
        return JSONResponse(record, status_code=201)

    def _validate_client_redirect(
        self, client_id: str, redirect_uri: str
    ) -> tuple[dict[str, Any] | None, JSONResponse | None]:
        client = self._clients.get(client_id)
        if client is None:
            return None, JSONResponse(
                {
                    "error": "invalid_client",
                    "error_description": "Unknown client_id. Register via /oauth/register first.",
                },
                status_code=400,
            )
        if redirect_uri not in client["redirect_uris"]:
            return None, JSONResponse(
                {
                    "error": "invalid_redirect_uri",
                    "error_description": "redirect_uri is not registered for this client.",
                },
                status_code=400,
            )
        return client, None

    async def authorize_get(self, request: Request) -> Response:
        params = request.query_params
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        response_type = params.get("response_type", "")
        state = params.get("state", "")
        code_challenge = params.get("code_challenge", "")
        code_challenge_method = params.get("code_challenge_method", "S256")
        scope = params.get("scope", "mcp:tools")

        if response_type != "code" or not client_id or not redirect_uri:
            return JSONResponse(
                {"error": "invalid_request", "error_description": "Missing required OAuth params"},
                status_code=400,
            )

        client, err = self._validate_client_redirect(client_id, redirect_uri)
        if err is not None:
            return err

        if code_challenge and code_challenge_method != "S256":
            return JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "Only S256 code_challenge_method is supported",
                },
                status_code=400,
            )

        assert client is not None
        client_name = str(client.get("client_name") or client_id)
        return HTMLResponse(
            self._render_login_page(
                client_id=client_id,
                client_name=client_name,
                redirect_uri=redirect_uri,
                state=state,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                scope=scope,
            )
        )

    async def authorize_post(self, request: Request) -> Response:
        form = await request.form()
        client_id = str(form.get("client_id", ""))
        redirect_uri = str(form.get("redirect_uri", ""))
        state = str(form.get("state", ""))
        code_challenge = str(form.get("code_challenge", ""))
        code_challenge_method = str(form.get("code_challenge_method", "S256"))
        scope = str(form.get("scope", "mcp:tools"))
        submitted_token = str(form.get("token", "")).strip()

        if not client_id or not redirect_uri:
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        client, err = self._validate_client_redirect(client_id, redirect_uri)
        if err is not None:
            return err

        if code_challenge and code_challenge_method != "S256":
            return JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "Only S256 code_challenge_method is supported",
                },
                status_code=400,
            )

        assert client is not None
        client_name = str(client.get("client_name") or client_id)
        if not submitted_token or not hmac.compare_digest(
            submitted_token.encode("utf-8"), self._master_token.encode("utf-8")
        ):
            return HTMLResponse(
                self._render_login_page(
                    client_id=client_id,
                    client_name=client_name,
                    redirect_uri=redirect_uri,
                    state=state,
                    code_challenge=code_challenge,
                    code_challenge_method=code_challenge_method,
                    scope=scope,
                    error="Invalid API Token. Please check DOCKGE_MCP_API_TOKEN and try again.",
                ),
                status_code=401,
            )

        self._prune_expired_codes()
        code = secrets.token_urlsafe(32)
        self._codes[code] = _AuthCodeRecord(
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            scope=scope,
            expires_at=time.time() + AUTH_CODE_TTL_SECONDS,
        )

        query: dict[str, str] = {"code": code}
        if state:
            query["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        return RedirectResponse(url=f"{redirect_uri}{sep}{urlencode(query)}", status_code=302)

    @staticmethod
    def _extract_basic_client_id(request: Request) -> str:
        auth = request.headers.get("authorization", "")
        scheme, _, encoded = auth.partition(" ")
        if scheme.lower() != "basic" or not encoded:
            return ""
        try:
            decoded = base64.b64decode(encoded).decode("utf-8")
        except Exception:
            return ""
        client_id, sep, _ = decoded.partition(":")
        return client_id if sep else ""

    async def token_endpoint(self, request: Request) -> JSONResponse:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            try:
                data: dict[str, Any] = await request.json()
            except Exception:
                return JSONResponse({"error": "invalid_request"}, status_code=400)
        else:
            form = await request.form()
            data = {k: str(v) for k, v in form.items()}

        if not data.get("client_id"):
            basic_client_id = self._extract_basic_client_id(request)
            if basic_client_id:
                data["client_id"] = basic_client_id

        grant_type = str(data.get("grant_type", ""))
        if grant_type == "authorization_code":
            return self._handle_authorization_code(data)
        if grant_type == "refresh_token":
            return self._handle_refresh_token(data)
        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    def _handle_authorization_code(self, data: dict[str, Any]) -> JSONResponse:
        self._prune_expired_codes()
        code = str(data.get("code", ""))
        client_id = str(data.get("client_id", ""))
        redirect_uri = str(data.get("redirect_uri", ""))
        code_verifier = str(data.get("code_verifier", ""))

        record = self._codes.pop(code, None)
        if record is None or time.time() > record.expires_at:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)

        if client_id and client_id != record.client_id:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)

        if redirect_uri != record.redirect_uri:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)

        if record.code_challenge:
            if record.code_challenge_method != "S256" or not code_verifier:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if not verify_pkce_s256(code_verifier, record.code_challenge):
                return JSONResponse({"error": "invalid_grant"}, status_code=400)

        return self._issue_token_pair(subject=record.client_id, scope=record.scope)

    def _handle_refresh_token(self, data: dict[str, Any]) -> JSONResponse:
        refresh_token = str(data.get("refresh_token", ""))
        payload = verify_signed_token(self._master_token, refresh_token, expected_typ="refresh")
        if payload is None:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        return self._issue_token_pair(
            subject=str(payload.get("sub", "mcp-client")),
            scope=str(payload.get("scope", "mcp:tools")),
        )

    def _issue_token_pair(self, *, subject: str, scope: str) -> JSONResponse:
        now = int(time.time())
        access_token = sign_token(
            self._master_token,
            {
                "typ": "access",
                "sub": subject,
                "scope": scope,
                "iat": now,
                "exp": now + ACCESS_TOKEN_TTL_SECONDS,
            },
        )
        refresh_token = sign_token(
            self._master_token,
            {
                "typ": "refresh",
                "sub": subject,
                "scope": scope,
                "iat": now,
                "exp": now + REFRESH_TOKEN_TTL_SECONDS,
            },
        )
        return JSONResponse(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_TTL_SECONDS,
                "refresh_token": refresh_token,
                "scope": scope,
            },
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    def routes(self) -> list[Route]:
        return [
            Route(
                "/.well-known/oauth-protected-resource",
                self.protected_resource_metadata,
                methods=["GET"],
            ),
            Route(
                "/.well-known/oauth-protected-resource/mcp",
                self.protected_resource_metadata,
                methods=["GET"],
            ),
            Route(
                "/.well-known/oauth-authorization-server",
                self.authorization_server_metadata,
                methods=["GET"],
            ),
            Route("/oauth/register", self.register_client, methods=["POST"]),
            Route("/oauth/authorize", self.authorize_get, methods=["GET"]),
            Route("/oauth/authorize", self.authorize_post, methods=["POST"]),
            Route("/oauth/token", self.token_endpoint, methods=["POST"]),
        ]

    @staticmethod
    def _render_login_page(
        *,
        client_id: str,
        client_name: str,
        redirect_uri: str,
        state: str,
        code_challenge: str,
        code_challenge_method: str,
        scope: str,
        error: str = "",
    ) -> str:
        e = html.escape
        err_block = f'<div class="err">{e(error)}</div>' if error else ""
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize dockge-mcp</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a; color: #e2e8f0; margin: 0; min-height: 100vh;
      display: flex; align-items: center; justify-content: center; padding: 20px;
    }}
    .card {{
      background: #1e293b; border: 1px solid #334155; border-radius: 14px;
      max-width: 420px; width: 100%; padding: 28px; box-shadow: 0 20px 50px rgba(0,0,0,.45);
    }}
    h1 {{ font-size: 20px; margin: 0 0 8px; color: #f8fafc; }}
    p {{ font-size: 14px; color: #94a3b8; margin: 0 0 20px; line-height: 1.5; }}
    label {{ display: block; font-size: 13px; color: #cbd5e1; margin-bottom: 6px; }}
    input[type="password"] {{
      width: 100%; box-sizing: border-box; padding: 11px 12px; border-radius: 8px;
      border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 14px;
    }}
    button {{
      margin-top: 16px; width: 100%; padding: 11px; border: 0; border-radius: 8px;
      background: #3b82f6; color: #fff; font-size: 15px; font-weight: 600; cursor: pointer;
    }}
    button:hover {{ background: #2563eb; }}
    .err {{
      background: rgba(239,68,68,.15); border: 1px solid #ef4444; color: #fca5a5;
      border-radius: 8px; padding: 10px 12px; font-size: 13px; margin-bottom: 16px;
    }}
    .meta {{ margin-top: 14px; font-size: 12px; color: #64748b; word-break: break-all; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize dockge-mcp</h1>
    <p>
      <strong>{e(client_name)}</strong> is requesting access to your Docker &amp; Dockge MCP.
    </p>
    {err_block}
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="{e(client_id)}" />
      <input type="hidden" name="redirect_uri" value="{e(redirect_uri)}" />
      <input type="hidden" name="state" value="{e(state)}" />
      <input type="hidden" name="code_challenge" value="{e(code_challenge)}" />
      <input type="hidden" name="code_challenge_method" value="{e(code_challenge_method)}" />
      <input type="hidden" name="scope" value="{e(scope)}" />
      <label for="token">API Token (DOCKGE_MCP_API_TOKEN)</label>
      <input
        id="token" name="token" type="password"
        autocomplete="current-password" required autofocus
      />
      <button type="submit">Approve &amp; Connect</button>
    </form>
    <div class="meta">Redirect: {e(redirect_uri)}</div>
  </div>
</body>
</html>"""
