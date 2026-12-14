# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""End-to-end over real Streamable HTTP (in-process ASGI): auth, host checks, one-time init.

Builds a FastMCP with the exact kwargs remote mode uses (``_fastmcp_kwargs``),
so these tests exercise the SDK's own RequireAuthMiddleware and
TransportSecurityMiddleware rather than mocks of them.
"""

from __future__ import annotations

import json

import pytest
from loguru import logger
from mcp.server.fastmcp import Context, FastMCP
from starlette.testclient import TestClient

import okta_mcp_server.server as server_module
from okta_mcp_server.server import OktaAppContext, _fastmcp_kwargs, okta_authorisation_flow
from okta_mcp_server.utils.runtime_config import load_runtime_config
from okta_mcp_server.utils.scope_guard import require_scopes
from tests.remote.helpers import FakeJWKClient, mint, new_rsa_key, remote_env

KEY = new_rsa_key()
HOST = "okta-mcp.example.com"


class _CountingManager:
    """Stands in for ServiceAuthManager; counts how often the lifespan context is used."""

    scopes = "okta.users.read"
    org_url = "https://example.okta.com"


@pytest.fixture
def app(monkeypatch):
    cfg = load_runtime_config(remote_env())
    kwargs = _fastmcp_kwargs(cfg)
    kwargs["token_verifier"]._jwks_client = FakeJWKClient(KEY.public_key())
    mcp = FastMCP("remote-test", lifespan=okta_authorisation_flow, **kwargs)

    seen_managers: list[object] = []

    @mcp.tool()
    @require_scopes("okta.users.read")
    async def whoami(ctx: Context) -> dict:
        # Progress/log notifications must not break stateless JSON responses
        # (list tools call ctx.info during fetch_all).
        await ctx.info("working...")
        seen_managers.append(ctx.request_context.lifespan_context.okta_auth_manager)
        return {"ok": True}

    # Simulate main(): the context is built once, before serving.
    manager = _CountingManager()
    monkeypatch.setattr(server_module, "_APP_CONTEXT", OktaAppContext(okta_auth_manager=manager))

    def _fail_if_constructed(*_a, **_k):
        raise AssertionError("lifespan must not re-authenticate per request")

    monkeypatch.setattr(server_module, "OktaAuthManager", _fail_if_constructed)

    with TestClient(mcp.streamable_http_app(), base_url=f"https://{HOST}") as client:
        yield client, manager, seen_managers


def _rpc(method: str, params: dict | None = None, rid: int = 1) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}


def _headers(token: str | None = None, **extra: str) -> dict[str, str]:
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    headers.update(extra)
    return headers


def test_no_token_is_401_with_resource_metadata(app):
    client, _, _ = app
    response = client.post("/mcp", json=_rpc("tools/list"), headers=_headers())
    assert response.status_code == 401
    assert "resource_metadata" in response.headers.get("www-authenticate", "")


def test_invalid_token_is_401(app):
    client, _, _ = app
    response = client.post("/mcp", json=_rpc("tools/list"), headers=_headers(mint(KEY, aud="api://wrong")))
    assert response.status_code == 401


def test_foreign_host_header_rejected(app):
    client, _, _ = app
    response = client.post("/mcp", json=_rpc("tools/list"), headers=_headers(mint(KEY), host="evil.example.com"))
    assert response.status_code == 421


def test_browser_origin_rejected(app):
    client, _, _ = app
    response = client.post(
        "/mcp", json=_rpc("tools/list"), headers=_headers(mint(KEY), origin="https://evil.example.com")
    )
    assert response.status_code == 403


def test_valid_token_calls_tool_and_context_is_built_once(app):
    client, manager, seen = app
    token = mint(KEY)
    for rid in (1, 2):
        response = client.post(
            "/mcp", json=_rpc("tools/call", {"name": "whoami", "arguments": {}}, rid), headers=_headers(token)
        )
        assert response.status_code == 200, response.text
        body = json.loads(response.text)
        assert body["result"]["isError"] is False
    # Two stateless requests, both served from the single pre-built context.
    assert seen == [manager, manager]


def test_audit_line_carries_identity_from_verified_token(app):
    """SPEC §7.1: the token verified by the SDK middleware must reach the audit record."""
    client, _, _ = app
    records: list[dict] = []
    sink = logger.add(lambda m: records.append(m.record), filter=lambda r: r["extra"].get("audit"))
    try:
        response = client.post(
            "/mcp", json=_rpc("tools/call", {"name": "whoami", "arguments": {}}), headers=_headers(mint(KEY))
        )
        assert response.status_code == 200, response.text
    finally:
        logger.remove(sink)
    assert len(records) == 1
    extra = records[0]["extra"]
    assert extra["tool"] == "whoami"
    assert extra["outcome"] == "ok"
    assert extra["principal"] == "token"
    assert extra["sub"] == "admin@example.com"
    assert extra["cid"] == "0oa-gateway"
    assert extra["uid"] == "00u-admin"
