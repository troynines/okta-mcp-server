# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Every registered tool must have a declared scope in TOOL_SCOPE_REGISTRY.

A tool missing from the registry is never pruned by scope and gets no stub, so
in writable stdio mode it is always exposed. (Read-only mode removes it via the
allowlist, but the registry must still be complete.)
"""

from __future__ import annotations

import importlib

import pytest

from okta_mcp_server.server import mcp
from okta_mcp_server.utils.scope_registry import TOOL_SCOPE_REGISTRY

TOOL_MODULES = [
    "okta_mcp_server.tools.applications.applications",
    "okta_mcp_server.tools.customization.brands.brands",
    "okta_mcp_server.tools.customization.custom_domains.custom_domains",
    "okta_mcp_server.tools.customization.themes.themes",
    "okta_mcp_server.tools.customization.custom_pages.custom_pages",
    "okta_mcp_server.tools.customization.custom_templates.custom_templates",
    "okta_mcp_server.tools.customization.email_domains.email_domains",
    "okta_mcp_server.tools.device_assurance.device_assurance",
    "okta_mcp_server.tools.groups.groups",
    "okta_mcp_server.tools.policies.policies",
    "okta_mcp_server.tools.system_logs.system_logs",
    "okta_mcp_server.tools.system_logs.login_failures",
    "okta_mcp_server.tools.user_resources.user_resources",
    "okta_mcp_server.tools.users.users",
]

#: Tools that intentionally need no Okta scope.
SCOPE_FREE = {"get_scope_status"}


@pytest.fixture(scope="module")
def registered_tools() -> set[str]:
    for module in TOOL_MODULES:
        importlib.import_module(module)
    return {tool.name for tool in mcp._tool_manager.list_tools() if not tool.name.endswith("_scope_info")}


def test_every_tool_has_a_declared_scope(registered_tools):
    missing = sorted(registered_tools - set(TOOL_SCOPE_REGISTRY) - SCOPE_FREE)
    assert not missing, f"Add these tools to TOOL_SCOPE_REGISTRY: {missing}"


def test_registry_has_no_stale_entries(registered_tools):
    stale = sorted(set(TOOL_SCOPE_REGISTRY) - registered_tools)
    assert not stale, f"Registry names tools that no longer exist: {stale}"


def test_scopes_follow_read_manage_convention():
    def ok(scope: str) -> bool:
        return scope.startswith("okta.") and scope.endswith((".read", ".manage"))

    bad = {name: scope for name, scope in TOOL_SCOPE_REGISTRY.items() if not ok(scope)}
    assert not bad
