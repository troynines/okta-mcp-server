# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Runtime configuration: stdio stays the default; remote mode fails closed (SPEC §1-2, ADR 0001)."""

from __future__ import annotations

import pytest

from okta_mcp_server.utils.runtime_config import ConfigError, is_read_only, load_runtime_config
from tests.remote.helpers import AUDIENCE, ISSUER, PUBLIC_URL, remote_env


class TestTransportParsing:
    """Unset/stdio still PARSE (so tests and tooling can import the server), but
    are not remote; server.main() and the lifespan refuse them (SPEC §1)."""

    def test_empty_env_is_not_remote(self):
        cfg = load_runtime_config({})
        assert cfg.transport == "stdio"
        assert cfg.is_remote is False
        assert cfg.auth is None

    @pytest.mark.parametrize("value", ["true", "1", "YES", "on"])
    def test_stdio_read_only_opt_in(self, value):
        assert load_runtime_config({"OKTA_MCP_READ_ONLY": value}).read_only is True

    def test_unrecognised_boolean_is_an_error_not_false(self):
        with pytest.raises(ConfigError):
            load_runtime_config({"OKTA_MCP_READ_ONLY": "ture"})

    def test_unknown_transport_rejected(self):
        with pytest.raises(ConfigError):
            load_runtime_config({"OKTA_MCP_TRANSPORT": "sse"})


class TestRemoteMode:
    def test_valid_env(self):
        cfg = load_runtime_config(remote_env())
        assert cfg.is_remote and cfg.read_only
        assert cfg.http_port == 8000
        assert cfg.public_url == PUBLIC_URL
        assert cfg.allowed_hosts == ("okta-mcp.example.com",)
        assert cfg.auth.issuer == ISSUER
        assert cfg.auth.audience == AUDIENCE
        assert cfg.auth.required_scopes == ("okta-mcp.read",)
        assert cfg.auth.allowed_client_ids is None
        assert cfg.auth.jwks_uri == f"{ISSUER}/v1/keys"

    @pytest.mark.parametrize(
        "missing",
        [
            "OKTA_MCP_HTTP_HOST",
            "OKTA_MCP_HTTP_PORT",
            "OKTA_MCP_PUBLIC_URL",
            "OKTA_MCP_AUTH_ISSUER",
            "OKTA_MCP_AUTH_AUDIENCE",
            "OKTA_MCP_AUTH_REQUIRED_SCOPES",
        ],
    )
    def test_every_security_value_is_required(self, missing):
        with pytest.raises(ConfigError, match=missing):
            load_runtime_config(remote_env(**{missing: ""}))

    def test_read_only_false_refused(self):
        with pytest.raises(ConfigError, match="read-only"):
            load_runtime_config(remote_env(OKTA_MCP_READ_ONLY="false"))

    @pytest.mark.parametrize(
        "var,value",
        [
            ("OKTA_MCP_PUBLIC_URL", "http://okta-mcp.example.com/mcp"),
            ("OKTA_MCP_PUBLIC_URL", "https://user:pw@okta-mcp.example.com/mcp"),
            ("OKTA_MCP_PUBLIC_URL", "https://okta-mcp.example.com/mcp?x=1"),
            ("OKTA_MCP_AUTH_ISSUER", "http://example.okta.com/oauth2/default"),
            ("OKTA_MCP_AUTH_JWKS_URI", "http://example.okta.com/keys"),
            ("OKTA_MCP_HTTP_PORT", "eighty"),
            ("OKTA_MCP_HTTP_PORT", "70000"),
        ],
    )
    def test_unsafe_values_rejected(self, var, value):
        with pytest.raises(ConfigError):
            load_runtime_config(remote_env(**{var: value}))

    def test_client_id_allowlist_parsed(self):
        cfg = load_runtime_config(remote_env(OKTA_MCP_AUTH_ALLOWED_CLIENT_IDS="0oa1 0oa2"))
        assert cfg.auth.allowed_client_ids == frozenset({"0oa1", "0oa2"})


def test_is_read_only_fails_closed_on_bad_config(monkeypatch):
    monkeypatch.setenv("OKTA_MCP_READ_ONLY", "maybe")
    assert is_read_only() is True


class TestEgressAndLoggingLimits:
    """SPEC §9: PII-bearing debug logs and bulk extraction are bounded in remote mode."""

    @pytest.mark.parametrize("level", ["DEBUG", "debug", "TRACE"])
    def test_debug_and_trace_refused(self, level):
        with pytest.raises(ConfigError, match="OKTA_LOG_LEVEL"):
            load_runtime_config(remote_env(OKTA_LOG_LEVEL=level))

    @pytest.mark.parametrize("level,expected", [("", "INFO"), ("warning", "WARNING"), ("ERROR", "ERROR")])
    def test_safe_levels_accepted(self, level, expected):
        assert load_runtime_config(remote_env(OKTA_LOG_LEVEL=level)).log_level == expected

    def test_log_file_refused(self):
        with pytest.raises(ConfigError, match="OKTA_LOG_FILE"):
            load_runtime_config(remote_env(OKTA_LOG_FILE="/tmp/okta.log"))

    def test_max_pages_defaults_low(self):
        assert load_runtime_config(remote_env()).max_pages == 10

    def test_max_pages_explicit(self):
        assert load_runtime_config(remote_env(OKTA_MCP_MAX_PAGES="50")).max_pages == 50

    @pytest.mark.parametrize("value", ["0", "501", "many", "-1"])
    def test_max_pages_out_of_range_refused(self, value):
        with pytest.raises(ConfigError, match="OKTA_MCP_MAX_PAGES"):
            load_runtime_config(remote_env(OKTA_MCP_MAX_PAGES=value))
