"""Tests for OAuth 2.1 (PKCE + DCR) flow and redirect/client validation."""

from __future__ import annotations

import base64
import hashlib
from urllib.parse import parse_qs, urlparse

from starlette.testclient import TestClient

from dockge_mcp import oauth as oauth_mod
from dockge_mcp.config import Settings
from dockge_mcp.server import create_app


def _pkce_pair() -> tuple[str, str]:
    verifier = "test-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _register_client(
    client: TestClient, redirect_uri: str = "https://client.example/callback"
) -> str:
    resp = client.post(
        "/oauth/register",
        json={"client_name": "Test MCP Client", "redirect_uris": [redirect_uri]},
    )
    assert resp.status_code == 201
    return resp.json()["client_id"]


def test_oauth_full_pkce_flow_and_refresh(test_settings: Settings, fake_docker) -> None:
    app = create_app(test_settings, docker_service=fake_docker)
    redirect_uri = "https://client.example/callback"
    verifier, challenge = _pkce_pair()

    with TestClient(app) as client:
        # Metadata endpoints are public
        prm = client.get("/.well-known/oauth-protected-resource")
        assert prm.status_code == 200
        assert prm.json()["resource"].endswith("/mcp")

        asm = client.get("/.well-known/oauth-authorization-server")
        assert asm.status_code == 200
        assert asm.json()["code_challenge_methods_supported"] == ["S256"]

        # Dynamic Client Registration
        client_id = _register_client(client, redirect_uri)

        # GET /oauth/authorize renders login page for registered client + redirect_uri
        auth_get = client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "state": "xyz-state",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        assert auth_get.status_code == 200
        assert "Test MCP Client" in auth_get.text

        # Wrong API token returns 401 without redirecting
        bad_login = client.post(
            "/oauth/authorize",
            data={
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "state": "xyz-state",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "token": "wrong-token",
            },
            follow_redirects=False,
        )
        assert bad_login.status_code == 401

        # Correct API token redirects with authorization code + state
        ok_login = client.post(
            "/oauth/authorize",
            data={
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "state": "xyz-state",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "token": test_settings.api_token,
            },
            follow_redirects=False,
        )
        assert ok_login.status_code == 302
        location = ok_login.headers["location"]
        parsed = urlparse(location)
        assert f"{parsed.scheme}://{parsed.netloc}{parsed.path}" == redirect_uri
        qs = parse_qs(parsed.query)
        assert qs["state"] == ["xyz-state"]
        code = qs["code"][0]

        # Exchange code for tokens with PKCE verifier
        token_resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert token_resp.status_code == 200
        tokens = token_resp.json()
        assert tokens["token_type"] == "Bearer"
        assert tokens["access_token"].startswith("dmcp.")
        assert tokens["refresh_token"].startswith("dmcp.")

        # Reusing the same authorization code fails
        replay = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert replay.status_code == 400
        assert replay.json()["error"] == "invalid_grant"

        # Access token works on /mcp
        mcp_resp = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {tokens['access_token']}",
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "oauth-test", "version": "1.0"},
                },
            },
        )
        assert mcp_resp.status_code == 200

        # Refresh token mints a new token pair
        refresh_resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
            },
        )
        assert refresh_resp.status_code == 200
        assert refresh_resp.json()["access_token"].startswith("dmcp.")


def test_oauth_rejects_unregistered_client_and_mismatched_redirect(
    test_settings: Settings, fake_docker
) -> None:
    app = create_app(test_settings, docker_service=fake_docker)
    good_redirect = "https://client.example/callback"
    evil_redirect = "https://evil.example/steal"
    _, challenge = _pkce_pair()

    with TestClient(app) as client:
        # Unregistered client_id is rejected on GET and POST
        get_unknown = client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": "forged-client-id",
                "redirect_uri": evil_redirect,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
            follow_redirects=False,
        )
        assert get_unknown.status_code == 400
        assert get_unknown.json()["error"] == "invalid_client"

        post_unknown = client.post(
            "/oauth/authorize",
            data={
                "client_id": "forged-client-id",
                "redirect_uri": evil_redirect,
                "token": test_settings.api_token,
            },
            follow_redirects=False,
        )
        assert post_unknown.status_code == 400
        assert post_unknown.json()["error"] == "invalid_client"

        # Registered client with unregistered redirect_uri is rejected on GET and POST
        client_id = _register_client(client, good_redirect)

        get_mismatch = client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": evil_redirect,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
            follow_redirects=False,
        )
        assert get_mismatch.status_code == 400
        assert get_mismatch.json()["error"] == "invalid_redirect_uri"

        post_mismatch = client.post(
            "/oauth/authorize",
            data={
                "client_id": client_id,
                "redirect_uri": evil_redirect,
                "token": test_settings.api_token,
            },
            follow_redirects=False,
        )
        assert post_mismatch.status_code == 400
        assert post_mismatch.json()["error"] == "invalid_redirect_uri"


def test_oauth_rejects_invalid_redirect_uris_at_registration(
    test_settings: Settings, fake_docker
) -> None:
    app = create_app(test_settings, docker_service=fake_docker)
    bad_uris = [
        "",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "https://client.example/cb#fragment",
        "https://",
        "not-a-uri",
        "https://client.example/cb with space",
    ]
    with TestClient(app) as client:
        for uri in bad_uris:
            resp = client.post("/oauth/register", json={"redirect_uris": [uri]})
            assert resp.status_code == 400, f"Expected 400 for {uri!r}"
            assert resp.json()["error"] == "invalid_redirect_uri"

        # Custom native app scheme and loopback HTTP are allowed
        for ok_uri in ("http://127.0.0.1:4321/cb", "cursor://callback"):
            resp = client.post("/oauth/register", json={"redirect_uris": [ok_uri]})
            assert resp.status_code == 201, f"Expected 201 for {ok_uri!r}"


def test_oauth_token_enforces_redirect_uri_client_id_and_pkce(
    test_settings: Settings, fake_docker
) -> None:
    app = create_app(test_settings, docker_service=fake_docker)
    redirect_uri = "https://client.example/callback"
    verifier, challenge = _pkce_pair()

    with TestClient(app) as client:
        client_id = _register_client(client, redirect_uri)
        other_client_id = _register_client(client, redirect_uri)

        def mint_code() -> str:
            resp = client.post(
                "/oauth/authorize",
                data={
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "token": test_settings.api_token,
                },
                follow_redirects=False,
            )
            assert resp.status_code == 302
            return parse_qs(urlparse(resp.headers["location"]).query)["code"][0]

        # Missing redirect_uri fails
        resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": mint_code(),
                "code_verifier": verifier,
            },
        )
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_grant"

        # Wrong client_id fails
        resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": other_client_id,
                "code": mint_code(),
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_grant"

        # Wrong PKCE verifier fails
        resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": mint_code(),
                "redirect_uri": redirect_uri,
                "code_verifier": "wrong-verifier",
            },
        )
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_grant"


def test_oauth_registered_clients_bounded(
    monkeypatch, test_settings: Settings, fake_docker
) -> None:
    monkeypatch.setattr(oauth_mod, "MAX_REGISTERED_CLIENTS", 3)
    app = create_app(test_settings, docker_service=fake_docker)
    redirect_uri = "https://client.example/callback"
    with TestClient(app) as client:
        first_id = _register_client(client, redirect_uri)
        for _ in range(3):
            latest_id = _register_client(client, redirect_uri)

        # Oldest client was evicted; newest still works
        evicted = client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": first_id,
                "redirect_uri": redirect_uri,
            },
        )
        assert evicted.status_code == 400
        assert evicted.json()["error"] == "invalid_client"

        kept = client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": latest_id,
                "redirect_uri": redirect_uri,
            },
        )
        assert kept.status_code == 200
