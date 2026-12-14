# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""fetch_all is capped deployment-wide in remote mode (SPEC §9.2)."""

from __future__ import annotations

from typing import ClassVar

import pytest

from okta_mcp_server.server import _fastmcp_kwargs
from okta_mcp_server.utils.pagination import paginate_all_results
from okta_mcp_server.utils.runtime_config import get_runtime_config, load_runtime_config
from tests.remote.helpers import remote_env


class _EndlessResponse:
    """SDK v3-style response that always advertises another page."""

    headers: ClassVar[dict[str, str]] = {"link": '<https://example.okta.com/api/v1/users?after=next>; rel="next"'}


async def _fetch_with_cap(monkeypatch, env: dict[str, str], requested_max: int) -> tuple[list, dict]:
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    get_runtime_config.cache_clear()

    async def next_page(_cursor):  # noqa: RUF029 - paginate_all_results awaits it (SDK v3 contract)
        return [{"id": "x"}], _EndlessResponse(), None

    return await paginate_all_results(
        _EndlessResponse(),
        [{"id": "first"}],
        max_pages=requested_max,
        delay_between_requests=0,
        next_page_fn=next_page,
    )


@pytest.mark.asyncio
async def test_remote_default_cap_overrides_caller(monkeypatch):
    items, info = await _fetch_with_cap(monkeypatch, remote_env(), requested_max=500)
    assert info["pages_fetched"] == 10
    assert len(items) == 10
    assert "10" in info["stop_reason"]  # the LLM is told the result was truncated


@pytest.mark.asyncio
async def test_remote_explicit_cap(monkeypatch):
    _, info = await _fetch_with_cap(monkeypatch, remote_env(OKTA_MCP_MAX_PAGES="3"), requested_max=500)
    assert info["pages_fetched"] == 3


@pytest.mark.asyncio
async def test_caller_cannot_raise_the_cap(monkeypatch):
    _, info = await _fetch_with_cap(monkeypatch, remote_env(OKTA_MCP_MAX_PAGES="3"), requested_max=10_000)
    assert info["pages_fetched"] == 3


def test_fastmcp_log_level_pinned():
    # FASTMCP_LOG_LEVEL in the environment must not override the validated level.
    assert _fastmcp_kwargs(load_runtime_config(remote_env()))["log_level"] == "INFO"
    assert _fastmcp_kwargs(load_runtime_config(remote_env(OKTA_LOG_LEVEL="SUCCESS")))["log_level"] == "INFO"
    assert _fastmcp_kwargs(load_runtime_config(remote_env(OKTA_LOG_LEVEL="ERROR")))["log_level"] == "ERROR"


@pytest.mark.asyncio
async def test_oin_catalog_walk_respects_cap(monkeypatch):
    """SPEC §9.2: list_catalog_apps has its own loop; it must apply the same cap."""
    import json
    from unittest.mock import patch

    from okta_mcp_server.tools.applications.applications import list_catalog_apps
    from tests.test_oin_catalog import _client_paged, _make_ctx

    for key, value in remote_env(OKTA_MCP_MAX_PAGES="2").items():
        monkeypatch.setenv(key, value)
    get_runtime_config.cache_clear()

    # Ten full pages are available; only two may be fetched.
    pages = [json.dumps([{"name": f"app_{p}_{i}"} for i in range(2)]) for p in range(10)]
    client = _client_paged(pages)
    with patch("okta_mcp_server.tools.applications.applications.get_okta_client", return_value=client):
        result = await list_catalog_apps(ctx=_make_ctx(), limit=2, fetch_all=True)

    assert result["pagination_info"]["pages_fetched"] == 2
    assert result["pagination_info"]["stopped_early"] is True
    assert "2" in result["pagination_info"]["stop_reason"]
    assert result["has_more"] is True
    assert client.get_request_executor.return_value.execute.await_count == 2  # no third request fired
