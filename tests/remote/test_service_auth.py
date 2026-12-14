# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Service credential for remote mode: SDK PrivateKey mode, key from file only (SPEC §5, ADR 0001)."""

from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from okta_mcp_server.utils.auth.service_auth import ServiceAuthManager, validate_org_url
from okta_mcp_server.utils.client import get_okta_client
from okta_mcp_server.utils.runtime_config import ConfigError
from tests.remote.helpers import new_rsa_key, pem


@pytest.fixture
def key_file(tmp_path):
    path = tmp_path / "okta.pem"
    path.write_bytes(pem(new_rsa_key()))
    os.chmod(path, 0o400)
    return str(path)


def _env(key_file: str, **overrides: str) -> dict[str, str]:
    env = {
        "OKTA_ORG_URL": "https://example.okta.com",
        "OKTA_CLIENT_ID": "0oa-service",
        "OKTA_SCOPES": "okta.users.read okta.groups.read",
        "OKTA_KEY_ID": "kid-1",
        "OKTA_PRIVATE_KEY_FILE": key_file,
    }
    env.update(overrides)
    return env


class TestValidateOrgUrl:
    @pytest.mark.parametrize(
        "raw,expected",
        [("example.okta.com", "https://example.okta.com"), ("https://example.okta.com/", "https://example.okta.com")],
    )
    def test_accepts(self, raw, expected):
        assert validate_org_url(raw) == expected

    @pytest.mark.parametrize(
        "raw",
        ["", "http://example.okta.com", "https://u:p@example.okta.com", "https://example.okta.com/admin", "ftp://x"],
    )
    def test_rejects(self, raw):
        with pytest.raises(ConfigError):
            validate_org_url(raw)


class TestServiceAuthManager:
    @pytest.mark.parametrize("missing", ["OKTA_CLIENT_ID", "OKTA_SCOPES", "OKTA_KEY_ID", "OKTA_PRIVATE_KEY_FILE"])
    def test_required(self, key_file, missing):
        with pytest.raises(ConfigError, match=missing):
            ServiceAuthManager(_env(key_file, **{missing: ""}))

    def test_key_in_env_var_refused(self, key_file):
        with pytest.raises(ConfigError, match="OKTA_PRIVATE_KEY_FILE"):
            ServiceAuthManager(_env(key_file, OKTA_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----"))

    def test_missing_key_file_refused(self, tmp_path):
        with pytest.raises(ConfigError, match="not readable"):
            ServiceAuthManager(_env(str(tmp_path / "nope.pem")))

    def test_client_uses_sdk_private_key_mode_and_is_cached(self, key_file):
        manager = ServiceAuthManager(_env(key_file))
        with patch("okta_mcp_server.utils.auth.service_auth.OktaClient") as client_cls:
            first = manager.get_client()
            second = manager.get_client()
        assert first is second
        client_cls.assert_called_once()
        config = client_cls.call_args.args[0]
        assert config["authorizationMode"] == "PrivateKey"
        assert config["privateKey"] == key_file  # a path, never the key material
        assert config["scopes"] == ["okta.users.read", "okta.groups.read"]
        assert config["kid"] == "kid-1"
        assert config["requestTimeout"] > 0  # SPEC §5.4: the SDK default (0) means no timeout

    @pytest.mark.asyncio
    async def test_get_okta_client_uses_cached_service_client(self, key_file):
        manager = ServiceAuthManager(_env(key_file))
        with patch("okta_mcp_server.utils.auth.service_auth.OktaClient") as client_cls:
            assert await get_okta_client(manager) is await get_okta_client(manager)
        client_cls.assert_called_once()

    def test_real_sdk_accepts_config_and_applies_timeout(self, key_file):
        # No network: constructing the SDK client only validates configuration.
        client = ServiceAuthManager(_env(key_file)).get_client()
        timeout = client.get_request_executor()._http_client._timeout
        assert timeout.total == 30

    def test_real_sdk_enables_dpop(self, key_file):
        """SPEC §5.5: Management API tokens are DPoP-bound to an in-memory key."""
        client = ServiceAuthManager(_env(key_file)).get_client()
        oauth = client.get_request_executor()._oauth
        assert oauth._dpop_enabled is True
        assert oauth._dpop_generator is not None  # crypto deps present; key generated in memory
