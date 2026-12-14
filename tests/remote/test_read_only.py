# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Read-only enforcement: allowlist pruning, public-API verification, call-time refusal (SPEC §4, ADR 0001)."""

from __future__ import annotations

import pytest
from mcp.server.fastmcp import FastMCP

from okta_mcp_server.server import _check_scopes_read_only
from okta_mcp_server.utils.runtime_config import ConfigError
from okta_mcp_server.utils.scope_guard import (
    LOCAL_SIDE_EFFECT_TOOLS,
    ReadOnlyViolation,
    enforce_read_only,
    read_only_allowlist,
    require_scopes,
    verify_read_only,
)
from okta_mcp_server.utils.scope_registry import TOOL_SCOPE_REGISTRY
from tests.conftest import _build_ctx


def _server_with(*names: str) -> FastMCP:
    server = FastMCP("test")
    for name in names:

        async def tool() -> str:  # noqa: RUF029 - awaited by require_scopes
            return "x"

        tool.__name__ = name
        server.tool()(tool)
    return server


class TestAllowlist:
    def test_contains_only_read_tools_and_status(self):
        allowed = read_only_allowlist()
        assert "get_scope_status" in allowed
        assert "list_users" in allowed
        for name, scope in TOOL_SCOPE_REGISTRY.items():
            if name in LOCAL_SIDE_EFFECT_TOOLS:
                continue
            assert (name in allowed) == scope.endswith(".read"), name

    def test_local_file_writers_excluded(self):
        # export_users_csv writes a file at a caller-chosen path: not a "read".
        assert "export_users_csv" not in read_only_allowlist()

    def test_confirm_delete_tools_not_allowed(self):
        allowed = read_only_allowlist()
        assert "confirm_delete_group" not in allowed
        assert "confirm_delete_application" not in allowed


class TestEnforcement:
    @pytest.mark.asyncio
    async def test_removes_write_and_unregistered_tools(self):
        server = _server_with("list_users", "delete_group", "brand_new_unregistered_tool", "get_scope_status")
        removed = enforce_read_only(server)
        assert sorted(removed) == ["brand_new_unregistered_tool", "delete_group"]
        assert {t.name for t in await server.list_tools()} == {"list_users", "get_scope_status"}
        await verify_read_only(server)  # does not raise

    @pytest.mark.asyncio
    async def test_verify_detects_leak_via_public_api(self):
        # Simulates a FastMCP change where private-API removal silently did nothing.
        server = _server_with("list_users", "delete_user")
        with pytest.raises(ReadOnlyViolation, match="delete_user"):
            await verify_read_only(server)


class TestScopeCheck:
    def test_manage_scope_refused(self):
        with pytest.raises(ConfigError, match=r"okta\.users\.manage"):
            _check_scopes_read_only("okta.users.read okta.users.manage")

    def test_read_and_oidc_scopes_allowed(self):
        _check_scopes_read_only("openid profile email offline_access okta.users.read okta.logs.read")


class TestCallTimeRefusal:
    @pytest.mark.asyncio
    async def test_write_tool_refused_in_read_only_mode(self, monkeypatch):
        monkeypatch.setenv("OKTA_MCP_READ_ONLY", "true")
        called = False

        @require_scopes("okta.groups.manage")
        async def delete_group(group_id: str, ctx=None) -> dict:  # noqa: RUF029 - awaited by require_scopes
            nonlocal called
            called = True
            return {"deleted": group_id}

        result = await delete_group("00g1", ctx=_build_ctx())
        assert called is False  # the body (and so the Okta API) never ran
        assert "read-only" in result["error"]

    @pytest.mark.asyncio
    async def test_read_tool_still_runs(self, monkeypatch):
        monkeypatch.setenv("OKTA_MCP_READ_ONLY", "true")

        @require_scopes("okta.groups.read")
        async def get_group(group_id: str, ctx=None) -> dict:  # noqa: RUF029 - awaited by require_scopes
            return {"id": group_id}

        assert await get_group("00g1", ctx=_build_ctx()) == {"id": "00g1"}


def test_stubs_skip_manage_scopes_in_read_only(monkeypatch):
    import okta_mcp_server.utils.scope_stubs as stubs
    from okta_mcp_server.utils.runtime_config import get_runtime_config

    monkeypatch.setenv("OKTA_MCP_READ_ONLY", "true")
    monkeypatch.setenv("OKTA_SCOPES", "")
    get_runtime_config.cache_clear()  # the import above may have cached a stdio/writable config
    monkeypatch.setattr(stubs, "SCOPE_STUB_REGISTRY", {})
    server = FastMCP("stubs-test")
    monkeypatch.setattr("okta_mcp_server.server.mcp", server)
    stubs._register_stubs()
    assert stubs.SCOPE_STUB_REGISTRY, "read stubs should still be registered"
    assert all(scope.endswith(".read") for scope in stubs.SCOPE_STUB_REGISTRY.values())


def test_remote_mode_registers_no_stubs(monkeypatch):
    """SPEC §4.6: remote callers cannot change scopes, so no stubs are advertised."""
    import okta_mcp_server.utils.scope_stubs as stubs
    from okta_mcp_server.utils.runtime_config import get_runtime_config
    from tests.remote.helpers import remote_env

    for key, value in remote_env().items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("OKTA_SCOPES", "")
    get_runtime_config.cache_clear()
    monkeypatch.setattr(stubs, "SCOPE_STUB_REGISTRY", {})
    server = FastMCP("remote-stubs-test")
    monkeypatch.setattr("okta_mcp_server.server.mcp", server)
    stubs._register_stubs()
    assert stubs.SCOPE_STUB_REGISTRY == {}


@pytest.mark.asyncio
async def test_stub_calls_are_audited_under_their_tool_name(monkeypatch):
    """SPEC §7.1: stubs are exposed tools, so they must be audited too."""
    from loguru import logger

    import okta_mcp_server.utils.scope_stubs as stubs
    from okta_mcp_server.utils.runtime_config import get_runtime_config

    monkeypatch.setenv("OKTA_SCOPES", "")
    get_runtime_config.cache_clear()
    monkeypatch.setattr(stubs, "SCOPE_STUB_REGISTRY", {})
    server = FastMCP("stub-audit-test")
    monkeypatch.setattr("okta_mcp_server.server.mcp", server)
    stubs._register_stubs()

    records: list[dict] = []
    sink = logger.add(lambda m: records.append(m.record), filter=lambda r: r["extra"].get("audit"))
    try:
        await server.call_tool("users_read_scope_info", {})
    finally:
        logger.remove(sink)
    assert [r["extra"]["tool"] for r in records] == ["users_read_scope_info"]
