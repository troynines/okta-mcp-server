# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

import asyncio
import os
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from loguru import logger
from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

from okta_mcp_server.utils.audit import audited
from okta_mcp_server.utils.auth.auth_manager import OktaAuthManager
from okta_mcp_server.utils.auth.service_auth import ServiceAuthManager
from okta_mcp_server.utils.runtime_config import ConfigError, RuntimeConfig, get_runtime_config
from okta_mcp_server.utils.scope_guard import (
    enforce_read_only,
    get_disabled_tools,
    get_startup_scopes,
    prune_tools_by_scope,
    verify_read_only,
)
from okta_mcp_server.utils.serialization import json_response

LOG_FILE = os.environ.get("OKTA_LOG_FILE")

# Transport/security mode is decided once, at import, because FastMCP validates
# its auth settings in __init__ and every tool module imports `mcp` from here.
# A bad remote configuration must stop the process before anything listens.
try:
    RUNTIME_CONFIG: RuntimeConfig = get_runtime_config()
except ConfigError as _exc:
    logger.error(f"Invalid runtime configuration: {_exc}")
    sys.exit(1)


@dataclass
class OktaAppContext:
    okta_auth_manager: OktaAuthManager | ServiceAuthManager


#: Built exactly once per process. In stateless Streamable HTTP the SDK enters
#: the lifespan on EVERY request (ADR 0001, Context), so the lifespan below must
#: only hand out this pre-built context, never re-authenticate or re-prune.
_APP_CONTEXT: OktaAppContext | None = None


def _check_scopes_read_only(scopes: str) -> None:
    """Fail closed if a read-only deployment is configured with any non-read Okta scope."""
    writes = sorted(s for s in scopes.split() if s.startswith("okta.") and not s.endswith(".read"))
    if writes:
        raise ConfigError(f"Read-only mode forbids these scopes in OKTA_SCOPES: {writes}")


async def _apply_read_only(server: FastMCP) -> None:
    enforce_read_only(server)
    await verify_read_only(server)  # raises ReadOnlyViolation → startup aborts


@asynccontextmanager
async def okta_authorisation_flow(server: FastMCP) -> AsyncIterator[OktaAppContext]:
    """
    Manages the application lifecycle. In remote mode the context was built in
    main() and is simply yielded. In stdio mode it initializes the OktaManager on
    first entry, re-using a cached token from the OS keyring when one is still
    valid, and caches the result.
    """
    global _APP_CONTEXT
    if _APP_CONTEXT is not None:
        yield _APP_CONTEXT
        return

    logger.info("Starting Okta authorization flow")
    manager = OktaAuthManager()

    if RUNTIME_CONFIG.read_only:
        try:
            _check_scopes_read_only(manager.scopes)
        except ConfigError as exc:
            logger.error(str(exc))
            sys.exit(1)

    if manager.is_cached_token_valid():
        logger.info("Re-using cached Okta token from keyring; skipping interactive auth")
    else:
        if not await manager.is_valid_token():
            logger.error("Authentication failed: no token available after refresh and re-auth")
            sys.exit(1)
        logger.info("Okta authentication completed (refresh or new auth)")

    prune_tools_by_scope(server, manager)
    if RUNTIME_CONFIG.read_only:
        await _apply_read_only(server)

    _APP_CONTEXT = OktaAppContext(okta_auth_manager=manager)
    yield _APP_CONTEXT


def _fastmcp_kwargs(config: RuntimeConfig) -> dict[str, Any]:
    """Constructor arguments for FastMCP. Empty (upstream defaults) in stdio mode."""
    if not config.is_remote:
        return {}

    from mcp.server.auth.settings import AuthSettings
    from mcp.server.transport_security import TransportSecuritySettings
    from pydantic import AnyHttpUrl

    from okta_mcp_server.utils.auth.token_verifier import OktaJWTVerifier

    assert config.auth is not None  # guaranteed by load_runtime_config
    return {
        "host": config.http_host,
        "port": config.http_port,
        # Okta Agent Gateway opens a new session per tool call; the SDK's
        # recommended production setting for that is stateless + JSON.
        "stateless_http": True,
        "json_response": True,
        "token_verifier": OktaJWTVerifier(config.auth),
        "auth": AuthSettings(
            issuer_url=AnyHttpUrl(config.auth.issuer),
            resource_server_url=AnyHttpUrl(config.public_url),
            required_scopes=list(config.auth.required_scopes),
            # Okta custom authorization servers issue their own `aud`, which
            # OktaJWTVerifier checks exactly, instead of the RFC 8707 resource URL.
            validate_token_resource=False,
        ),
        # Binding to 0.0.0.0 disables the SDK's automatic DNS-rebinding
        # protection, so turn it on explicitly: only the public host is a valid
        # Host header, and no browser Origin is allowed (server-to-server only).
        "transport_security": TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=list(config.allowed_hosts),
            allowed_origins=[],
        ),
    }


mcp = FastMCP("Okta IDaaS MCP Server", lifespan=okta_authorisation_flow, **_fastmcp_kwargs(RUNTIME_CONFIG))


if RUNTIME_CONFIG.is_remote:

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(_request: Request) -> JSONResponse:  # noqa: RUF029 - Starlette routes must be async
        """Unauthenticated liveness/readiness probe. Returns no org or tool data."""
        return JSONResponse({"status": "ok"})


# ---------------------------------------------------------------------------
# Scope-status tool — always available, no scope requirement
# ---------------------------------------------------------------------------

@mcp.tool()
@audited
@json_response
async def get_scope_status() -> dict:
    """Report which Okta MCP tools are active and which are disabled due to missing OAuth scopes.

    Call this tool whenever:
    - A user asks you to perform an Okta operation but no matching tool is available.
    - You are unsure whether a capability is supported.
    - You want to explain why a specific action cannot be performed.

    Returns a dict with:
    - ``configured_scopes``: list of OAuth scopes present in the token at startup.
    - ``disabled_tools``: dict mapping each disabled tool name to the scope it requires.
    - ``instructions``: actionable steps the user must take to enable the missing tools.

    IMPORTANT: If the user asks you to perform an action and the required tool appears
    in ``disabled_tools``, do NOT attempt the operation. Instead, tell the user:
    "This tool is not available because the scope '<scope>' is missing from your token.
    Follow the instructions below to enable it and restart the MCP server."
    """
    disabled = get_disabled_tools()
    configured = sorted(get_startup_scopes())

    if RUNTIME_CONFIG.read_only:
        # Never advise adding write scopes in a read-only deployment (ADR 0001 §4).
        disabled = {tool: scope for tool, scope in disabled.items() if scope.endswith(".read")}
        if not disabled:
            return {
                "configured_scopes": configured,
                "disabled_tools": {},
                "read_only": True,
                "instructions": (
                    "This server is read-only by policy. Write operations are unavailable and "
                    "cannot be enabled by adding scopes."
                ),
            }

    if not disabled:
        return {
            "configured_scopes": configured,
            "disabled_tools": {},
            "instructions": "All tools are active. No missing scopes.",
        }

    # Group disabled tools by the scope they need
    by_scope: dict[str, list[str]] = {}
    for tool_name, required_scope in sorted(disabled.items()):
        by_scope.setdefault(required_scope, []).append(tool_name)

    scope_summary = [
        {"missing_scope": scope, "disabled_tools": sorted(tools)}
        for scope, tools in sorted(by_scope.items())
    ]

    missing_scopes = sorted(by_scope.keys())

    instructions = (
        "The following OAuth 2.0 scopes are missing from your token. "
        "To enable the associated tools:\n"
        "1. Open your MCP client configuration file (e.g. mcp.json or settings.json).\n"
        "2. Find the OKTA_SCOPES environment variable for this server.\n"
        "3. Add the missing scope(s) listed above (space-separated).\n"
        "4. Grant the same scope(s) to your Okta API Services application "
        "(Admin Console → Applications → your app → Okta API Scopes).\n"
        "5. Save the file and restart the MCP server.\n\n"
        f"Missing scope(s): {', '.join(missing_scopes)}"
    )

    return {
        "configured_scopes": configured,
        "disabled_tools": disabled,
        "by_scope": scope_summary,
        "instructions": instructions,
    }


def main():
    """Run the Okta Open Source MCP Server."""
    logger.remove()

    if LOG_FILE:
        logger.add(
            LOG_FILE,
            mode="w",
            level=os.environ.get("OKTA_LOG_LEVEL", "INFO"),
            retention="5 days",
            enqueue=True,
            serialize=True,
        )

    logger.add(
        sys.stderr, level=os.environ.get("OKTA_LOG_LEVEL", "INFO"), format="{time} {level} {message}", serialize=True
    )

    logger.info("Starting Okta Open Source MCP Server")
    from okta_mcp_server.tools.applications import applications  # noqa: F401
    from okta_mcp_server.tools.customization.brands import brands  # noqa: F401
    from okta_mcp_server.tools.customization.custom_domains import custom_domains  # noqa: F401
    from okta_mcp_server.tools.customization.themes import themes  # noqa: F401
    from okta_mcp_server.tools.customization.custom_pages import custom_pages  # noqa: F401
    from okta_mcp_server.tools.customization.custom_templates import custom_templates  # noqa: F401
    from okta_mcp_server.tools.customization.email_domains import email_domains  # noqa: F401
    from okta_mcp_server.tools.device_assurance import device_assurance  # noqa: F401
    from okta_mcp_server.tools.groups import groups  # noqa: F401
    from okta_mcp_server.tools.policies import policies  # noqa: F401
    from okta_mcp_server.tools.system_logs import system_logs  # noqa: F401
    from okta_mcp_server.tools.system_logs import login_failures  # noqa: F401
    from okta_mcp_server.tools.user_resources import user_resources  # noqa: F401
    from okta_mcp_server.tools.users import users  # noqa: F401
    from okta_mcp_server.utils import scope_stubs  # noqa: F401

    if not RUNTIME_CONFIG.is_remote:
        mcp.run()
        return

    _start_remote()


def _start_remote() -> None:
    """Authenticate, prune and verify ONCE, then serve Streamable HTTP (ADR 0001 §6)."""
    global _APP_CONTEXT
    assert RUNTIME_CONFIG.auth is not None
    try:
        manager = ServiceAuthManager()
        _check_scopes_read_only(manager.scopes)
    except ConfigError as exc:
        logger.error(f"Refusing to start: {exc}")
        sys.exit(1)

    if RUNTIME_CONFIG.auth.allowed_client_ids is None:
        logger.warning(
            "OKTA_MCP_AUTH_ALLOWED_CLIENT_IDS is not set: any client holding a valid token for this "
            "audience is accepted. Set it to the Agent Gateway's client id once confirmed."
        )

    prune_tools_by_scope(mcp, manager)
    try:
        asyncio.run(_apply_read_only(mcp))
    except Exception as exc:
        logger.error(f"Refusing to start: {exc}")
        sys.exit(1)

    _APP_CONTEXT = OktaAppContext(okta_auth_manager=manager)
    logger.info(
        f"Serving Streamable HTTP on {RUNTIME_CONFIG.http_host}:{RUNTIME_CONFIG.http_port} "
        f"(public URL {RUNTIME_CONFIG.public_url}, read-only)"
    )
    mcp.run(transport="streamable-http")
