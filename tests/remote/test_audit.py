# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Audit log: one line per call, caller identity, argument names but never values (SPEC §7, ADR 0001)."""

from __future__ import annotations

import pytest
from loguru import logger
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken

from okta_mcp_server.utils.scope_guard import require_scopes
from tests.conftest import _build_ctx


@pytest.fixture
def audit_records():
    records: list[dict] = []
    sink_id = logger.add(lambda m: records.append(m.record), filter=lambda r: r["extra"].get("audit"))
    yield records
    logger.remove(sink_id)


@pytest.fixture
def as_gateway_user():
    token = AccessToken(
        token="t",
        client_id="0oa-gateway",
        scopes=["okta-mcp.read"],
        subject="admin@example.com",
        claims={"uid": "00u-admin", "jti": "AT.1"},
    )
    reset = auth_context_var.set(AuthenticatedUser(token))
    yield
    auth_context_var.reset(reset)


@pytest.mark.asyncio
async def test_audit_line_has_identity_and_no_argument_values(audit_records, as_gateway_user):
    @require_scopes("okta.users.read")
    async def list_users(ctx=None, search: str = "", limit: int = 20) -> dict:  # noqa: RUF029 - awaited by require_scopes
        return {"items": []}

    secret_filter = 'profile.email eq "victim@example.com"'
    await list_users(ctx=_build_ctx(), search=secret_filter)

    assert len(audit_records) == 1
    extra = audit_records[0]["extra"]
    assert extra["tool"] == "list_users"
    assert extra["outcome"] == "ok"
    assert extra["sub"] == "admin@example.com"
    assert extra["cid"] == "0oa-gateway"
    assert extra["uid"] == "00u-admin"
    assert extra["arg_names"] == ["search"]
    assert "victim@example.com" not in repr(audit_records[0])


@pytest.mark.asyncio
async def test_denied_and_error_outcomes(audit_records, monkeypatch):
    monkeypatch.setenv("OKTA_MCP_READ_ONLY", "true")

    @require_scopes("okta.users.manage")
    async def deactivate_user(user_id: str, ctx=None) -> dict:  # noqa: RUF029 - awaited by require_scopes
        return {"ok": True}

    @require_scopes("okta.users.read")
    async def get_user(user_id: str, ctx=None) -> dict:  # noqa: RUF029 - awaited by require_scopes
        return {"error": "Error: not found"}

    await deactivate_user("00u1", ctx=_build_ctx())
    await get_user("00u1", ctx=_build_ctx())
    assert [r["extra"]["outcome"] for r in audit_records] == ["denied", "error"]
    assert audit_records[0]["extra"]["principal"] == "local"


@pytest.mark.asyncio
async def test_exception_still_audited(audit_records):
    @require_scopes("okta.users.read")
    async def get_user(user_id: str, ctx=None) -> dict:  # noqa: RUF029 - awaited by require_scopes
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        await get_user("00u1", ctx=_build_ctx())
    assert audit_records[0]["extra"]["outcome"] == "exception"
