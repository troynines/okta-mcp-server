# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Runtime (transport / security-mode) configuration for the Okta MCP Server.

This is the single place that reads the environment variables which decide
*how* the server runs. Only remote ``streamable-http`` behind Okta Agent
Gateway is permitted (docs/adr/0001, docs/adr/0002). An unset value or
``stdio`` still *parses*, so this module can be imported in tests and tooling,
but ``server.main()`` and the lifespan refuse to serve it (SPEC §1).

Security posture (SPEC §2, ADR 0001): remote mode is **fail-closed**. Every
security-relevant value must be supplied explicitly. A missing or malformed
value raises :class:`ConfigError` and the server refuses to start; no default
is ever invented for an issuer, audience, scope, URL, host, port or key path.
"""

from __future__ import annotations

import functools
import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

Transport = Literal["stdio", "streamable-http"]

#: Env-var names, kept as constants so docs, tests and code cannot drift apart.
ENV_TRANSPORT = "OKTA_MCP_TRANSPORT"
ENV_READ_ONLY = "OKTA_MCP_READ_ONLY"
ENV_HTTP_HOST = "OKTA_MCP_HTTP_HOST"
ENV_HTTP_PORT = "OKTA_MCP_HTTP_PORT"
ENV_PUBLIC_URL = "OKTA_MCP_PUBLIC_URL"
ENV_AUTH_ISSUER = "OKTA_MCP_AUTH_ISSUER"
ENV_AUTH_AUDIENCE = "OKTA_MCP_AUTH_AUDIENCE"
ENV_AUTH_REQUIRED_SCOPES = "OKTA_MCP_AUTH_REQUIRED_SCOPES"
ENV_AUTH_ALLOWED_CLIENT_IDS = "OKTA_MCP_AUTH_ALLOWED_CLIENT_IDS"
ENV_AUTH_JWKS_URI = "OKTA_MCP_AUTH_JWKS_URI"
ENV_MAX_PAGES = "OKTA_MCP_MAX_PAGES"
ENV_LOG_LEVEL = "OKTA_LOG_LEVEL"
ENV_LOG_FILE = "OKTA_LOG_FILE"

#: Upstream's fetch_all ceiling (pages). Remote mode uses a much lower cap.
UPSTREAM_MAX_PAGES = 500
#: Remote default: 10 pages (about 2,000 records at 200 per page) per tool call.
#: Bounds how much directory data one (possibly prompt-injected) call can pull
#: out (SPEC §9.2). Operators may raise it explicitly, up to UPSTREAM_MAX_PAGES.
REMOTE_DEFAULT_MAX_PAGES = 10

#: Remote-mode log levels. DEBUG/TRACE are refused: about 27 upstream debug
#: lines log search filters and profile values (PII), which would defeat the
#: audit log's names-only design (SPEC §9.1).
_REMOTE_LOG_LEVELS = ("INFO", "SUCCESS", "WARNING", "ERROR", "CRITICAL")

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


class ConfigError(ValueError):
    """Raised when runtime configuration is missing or unsafe. Never contains secrets."""


@dataclass(frozen=True)
class InboundAuthConfig:
    """How inbound Bearer tokens (from Okta Agent Gateway) are validated."""

    issuer: str
    audience: str
    required_scopes: tuple[str, ...]
    #: ``None`` means "any client" (a warning is logged at startup).
    allowed_client_ids: frozenset[str] | None
    jwks_uri: str


@dataclass(frozen=True)
class RuntimeConfig:
    transport: Transport
    read_only: bool
    http_host: str | None = None
    http_port: int | None = None
    #: The exact URL the gateway calls, e.g. ``https://okta-mcp.example.com/mcp``.
    public_url: str | None = None
    #: ``Host`` header values accepted by DNS-rebinding protection.
    allowed_hosts: tuple[str, ...] = ()
    auth: InboundAuthConfig | None = None
    #: Ceiling on pages fetched by one ``fetch_all`` call (utils/pagination.py).
    max_pages: int = UPSTREAM_MAX_PAGES
    log_level: str = "INFO"

    @property
    def is_remote(self) -> bool:
        return self.transport == "streamable-http"


# ---------------------------------------------------------------------------
# Small parsing helpers
# ---------------------------------------------------------------------------


def _get(env: Mapping[str, str], name: str) -> str:
    return (env.get(name) or "").strip()


def _require(env: Mapping[str, str], name: str) -> str:
    value = _get(env, name)
    if not value:
        raise ConfigError(f"{name} must be set when {ENV_TRANSPORT}=streamable-http")
    return value


def _parse_bool(name: str, raw: str) -> bool:
    lowered = raw.lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    # An unrecognised value is an error, not "false": a typo must not silently
    # disable a security control.
    raise ConfigError(f"{name} must be one of {sorted(_TRUE | _FALSE)}")


def _require_https_url(name: str, raw: str, *, allow_path: bool) -> str:
    """Validate an https URL: no userinfo, query or fragment; path optional."""
    parts = urlsplit(raw)
    if parts.scheme != "https":
        raise ConfigError(f"{name} must use https://")
    if not parts.hostname:
        raise ConfigError(f"{name} must include a host")
    if parts.username or parts.password:
        raise ConfigError(f"{name} must not contain credentials")
    if parts.query or parts.fragment:
        raise ConfigError(f"{name} must not contain a query string or fragment")
    if not allow_path and parts.path not in ("", "/"):
        raise ConfigError(f"{name} must not contain a path")
    return raw.rstrip("/") if not allow_path else raw


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------


def load_runtime_config(env: Mapping[str, str] | None = None) -> RuntimeConfig:
    """Build and validate the runtime configuration from ``env`` (default: ``os.environ``)."""
    env = os.environ if env is None else env

    transport_raw = _get(env, ENV_TRANSPORT) or "stdio"
    if transport_raw not in ("stdio", "streamable-http"):
        raise ConfigError(f"{ENV_TRANSPORT} must be 'stdio' or 'streamable-http'")

    read_only_raw = _get(env, ENV_READ_ONLY)

    if transport_raw == "stdio":
        # Upstream default: read-only is opt-in for local use.
        read_only = _parse_bool(ENV_READ_ONLY, read_only_raw) if read_only_raw else False
        return RuntimeConfig(transport="stdio", read_only=read_only)

    # ---- Remote mode: everything below is mandatory (ADR 0001 §2) ----------
    if read_only_raw and not _parse_bool(ENV_READ_ONLY, read_only_raw):
        raise ConfigError(
            f"{ENV_READ_ONLY}=false is not supported with streamable-http: remote mode is "
            "read-only until a superseding ADR designs write controls (docs/adr/0001)"
        )

    http_host = _require(env, ENV_HTTP_HOST)
    port_raw = _require(env, ENV_HTTP_PORT)
    try:
        http_port = int(port_raw)
    except ValueError as exc:
        raise ConfigError(f"{ENV_HTTP_PORT} must be an integer") from exc
    if not 1 <= http_port <= 65535:
        raise ConfigError(f"{ENV_HTTP_PORT} must be between 1 and 65535")

    public_url = _require_https_url(ENV_PUBLIC_URL, _require(env, ENV_PUBLIC_URL), allow_path=True)
    public_host = urlsplit(public_url).netloc  # host[:port], as sent in the Host header

    issuer = _require_https_url(ENV_AUTH_ISSUER, _require(env, ENV_AUTH_ISSUER), allow_path=True).rstrip("/")
    audience = _require(env, ENV_AUTH_AUDIENCE)

    required_scopes = tuple(_require(env, ENV_AUTH_REQUIRED_SCOPES).split())

    client_ids_raw = _get(env, ENV_AUTH_ALLOWED_CLIENT_IDS)
    allowed_client_ids = frozenset(client_ids_raw.split()) if client_ids_raw else None

    # ---- Data-egress and logging limits (SPEC §9) -------------------------
    max_pages_raw = _get(env, ENV_MAX_PAGES)
    if max_pages_raw:
        try:
            max_pages = int(max_pages_raw)
        except ValueError as exc:
            raise ConfigError(f"{ENV_MAX_PAGES} must be an integer") from exc
        if not 1 <= max_pages <= UPSTREAM_MAX_PAGES:
            raise ConfigError(f"{ENV_MAX_PAGES} must be between 1 and {UPSTREAM_MAX_PAGES}")
    else:
        max_pages = REMOTE_DEFAULT_MAX_PAGES

    log_level = (_get(env, ENV_LOG_LEVEL) or "INFO").upper()
    if log_level not in _REMOTE_LOG_LEVELS:
        raise ConfigError(
            f"{ENV_LOG_LEVEL}={log_level} is not allowed in remote mode (debug logs contain PII); "
            f"use one of {list(_REMOTE_LOG_LEVELS)}"
        )
    if _get(env, ENV_LOG_FILE):
        # Logs go to stdout for the cluster's log pipeline. A local file would
        # leave audit records (and anything else) inside the pod, and it breaks
        # the read-only root filesystem.
        raise ConfigError(f"{ENV_LOG_FILE} is not supported in remote mode; logs go to stdout")

    jwks_raw = _get(env, ENV_AUTH_JWKS_URI)
    # Okta authorization servers publish signing keys at {issuer}/v1/keys.
    jwks_uri = _require_https_url(ENV_AUTH_JWKS_URI, jwks_raw, allow_path=True) if jwks_raw else f"{issuer}/v1/keys"

    return RuntimeConfig(
        transport="streamable-http",
        read_only=True,
        http_host=http_host,
        http_port=http_port,
        public_url=public_url,
        allowed_hosts=(public_host,),
        max_pages=max_pages,
        log_level=log_level,
        auth=InboundAuthConfig(
            issuer=issuer,
            audience=audience,
            required_scopes=required_scopes,
            allowed_client_ids=allowed_client_ids,
            jwks_uri=jwks_uri,
        ),
    )


@functools.cache
def get_runtime_config() -> RuntimeConfig:
    """Process-wide cached config. Tests call ``get_runtime_config.cache_clear()``."""
    return load_runtime_config()


def max_fetch_pages() -> int:
    """Page ceiling for fetch_all. Errors fall back to the remote default (fail closed)."""
    try:
        return get_runtime_config().max_pages
    except ConfigError:
        return REMOTE_DEFAULT_MAX_PAGES


def is_read_only() -> bool:
    """True when write tools must be unavailable. Errors are treated as read-only (fail closed)."""
    try:
        return get_runtime_config().read_only
    except ConfigError:
        return True
