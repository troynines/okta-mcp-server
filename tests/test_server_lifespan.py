# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""The lifespan and entry point refuse every transport except remote (SPEC §1, ADR 0002).

Fork note: the upstream tests here covered the stdio lifespan (keyring cache,
device-flow re-auth, pruning). That path is disabled, so they are replaced by
tests proving it cannot be reached.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

import okta_mcp_server.server as server
from okta_mcp_server.server import OktaAppContext, TransportDisabledError, okta_authorisation_flow
from okta_mcp_server.utils.runtime_config import load_runtime_config
from tests.remote.helpers import remote_env


class TestLifespan:
    @pytest.mark.asyncio
    async def test_yields_prebuilt_remote_context(self, monkeypatch):
        context = OktaAppContext(okta_auth_manager=MagicMock())
        monkeypatch.setattr(server, "_APP_CONTEXT", context)
        async with okta_authorisation_flow(MagicMock()) as ctx:
            assert ctx is context

    @pytest.mark.asyncio
    async def test_refuses_without_remote_context(self, monkeypatch):
        """`mcp run server.py` (stdio, bypassing main) must not reach device flow or keyring."""
        device_flow = MagicMock(side_effect=AssertionError("device flow must never start"))
        monkeypatch.setattr("okta_mcp_server.utils.auth.auth_manager.OktaAuthManager", device_flow)
        with pytest.raises(TransportDisabledError):
            async with okta_authorisation_flow(MagicMock()):
                pass
        device_flow.assert_not_called()


class TestEntryPoint:
    @pytest.mark.parametrize("env", [{}, {"OKTA_MCP_TRANSPORT": "stdio"}], ids=["unset", "stdio"])
    def test_main_refuses_non_remote_transport(self, monkeypatch, env):
        monkeypatch.setattr(server, "RUNTIME_CONFIG", load_runtime_config(env))
        run = MagicMock()
        monkeypatch.setattr(server.mcp, "run", run)
        start_remote = MagicMock()
        monkeypatch.setattr(server, "_start_remote", start_remote)
        with pytest.raises(SystemExit) as exc:
            server.main()
        assert exc.value.code == 1
        run.assert_not_called()
        start_remote.assert_not_called()

    def test_main_starts_remote_transport(self, monkeypatch):
        monkeypatch.setattr(server, "RUNTIME_CONFIG", load_runtime_config(remote_env()))
        start_remote = MagicMock()
        monkeypatch.setattr(server, "_start_remote", start_remote)
        server.main()
        start_remote.assert_called_once()
