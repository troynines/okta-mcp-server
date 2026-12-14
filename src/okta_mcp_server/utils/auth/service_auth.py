# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Service-to-Okta credential for remote (Streamable HTTP) mode.

In remote mode there is no human at a terminal, no browser and no OS keyring.
The server calls the Okta Management API as an **API Services app** using the
official Okta SDK's ``PrivateKey`` authorization mode (OAuth 2.0 client
credentials with a ``private_key_jwt`` client assertion, ADR 0001 §5).

- The private key is read from a **file** (``OKTA_PRIVATE_KEY_FILE``), which in
  AKS is a Key Vault secret mounted by the Secrets Store CSI driver. It is never
  copied into an environment variable or a log line.
- One ``OktaClient`` is built per process. The SDK caches and renews the access
  token itself, so we do not mint a token per tool call.

``ServiceAuthManager`` exposes the same small surface tools already use on
``OktaAuthManager`` (``org_url``, ``scopes``, ``is_valid_token``), so no tool
code changes.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from urllib.parse import urlsplit

from loguru import logger
from okta.client import Client as OktaClient

from okta_mcp_server.utils.runtime_config import ConfigError

USER_AGENT = "okta-mcp-server-remote"

#: Total per-request timeout (seconds) for the Okta SDK, covering both token
#: requests and Management API calls. The SDK's default is 0, which it treats as
#: NO timeout (aiohttp ClientTimeout(total=None)), so a stalled connection would
#: hang a tool call forever (SPEC §5.4).
SDK_REQUEST_TIMEOUT_SECONDS = 30


def validate_org_url(raw: str | None) -> str:
    """Return a normalised ``https://host`` org URL, or raise :class:`ConfigError`.

    Bearer tokens and signed client assertions are sent to this host, so it
    must be an https origin with no path, credentials, query or fragment.
    """
    value = (raw or "").strip()
    if not value:
        raise ConfigError("OKTA_ORG_URL must be set")
    if "://" not in value:
        value = "https://" + value  # upstream accepted bare hostnames
    parts = urlsplit(value)
    if parts.scheme != "https":
        raise ConfigError("OKTA_ORG_URL must use https://")
    if not parts.hostname or parts.username or parts.password:
        raise ConfigError("OKTA_ORG_URL must be a plain host without credentials")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ConfigError("OKTA_ORG_URL must not contain a path, query or fragment")
    return f"https://{parts.netloc}"


class ServiceAuthManager:
    """Holds the API Services app credential and a single cached Okta SDK client."""

    def __init__(self, env: Mapping[str, str] | None = None) -> None:
        env = os.environ if env is None else env

        self.org_url = validate_org_url(env.get("OKTA_ORG_URL"))

        self.client_id = (env.get("OKTA_CLIENT_ID") or "").strip()
        if not self.client_id:
            raise ConfigError("OKTA_CLIENT_ID must be set")

        # ``scopes`` is read by utils/scope_guard.py as a space-separated string.
        self.scopes = " ".join((env.get("OKTA_SCOPES") or "").split())
        if not self.scopes:
            raise ConfigError("OKTA_SCOPES must be set")

        self.key_id = (env.get("OKTA_KEY_ID") or "").strip()
        if not self.key_id:
            raise ConfigError("OKTA_KEY_ID must be set")

        if (env.get("OKTA_PRIVATE_KEY") or "").strip():
            # A key in an env var leaks via `kubectl describe`, /proc and crash dumps.
            raise ConfigError("OKTA_PRIVATE_KEY is not accepted in remote mode; use OKTA_PRIVATE_KEY_FILE")

        self.private_key_file = (env.get("OKTA_PRIVATE_KEY_FILE") or "").strip()
        if not self.private_key_file:
            raise ConfigError("OKTA_PRIVATE_KEY_FILE must be set")
        self._check_key_file(self.private_key_file)

        self._client: OktaClient | None = None
        logger.info(f"Service credential configured for org {self.org_url}")

    @staticmethod
    def _check_key_file(path: str) -> None:
        try:
            st = os.stat(path)
        except OSError as exc:
            raise ConfigError(f"OKTA_PRIVATE_KEY_FILE is not readable ({type(exc).__name__})") from exc
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError("OKTA_PRIVATE_KEY_FILE must be a regular file")
        if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            # Not fatal: CSI mounts are often 0644 inside a single-user pod.
            # Flag it so the operator can tighten the mount's file permissions.
            logger.warning("OKTA_PRIVATE_KEY_FILE is readable by group/other; restrict it to the owner (0400)")

    def get_client(self) -> OktaClient:
        """Return the process-wide Okta SDK client (created on first use)."""
        if self._client is None:
            self._client = OktaClient(
                {
                    "orgUrl": self.org_url,
                    "authorizationMode": "PrivateKey",
                    "clientId": self.client_id,
                    "scopes": self.scopes.split(),
                    # The SDK reads the PEM from this path itself.
                    "privateKey": self.private_key_file,
                    "kid": self.key_id,
                    "userAgent": USER_AGENT,
                    "requestTimeout": SDK_REQUEST_TIMEOUT_SECONDS,
                    # DPoP (RFC 9449) binds the Management API token to a key the
                    # SDK generates in memory (rotated every 24 h). A leaked token
                    # is then useless without that key (SPEC §5.5). The app must
                    # have "Require DPoP header" enabled (docs/okta-tenant-setup.md).
                    "dpopEnabled": True,
                }
            )
        return self._client

    # --- OktaAuthManager-compatible surface --------------------------------

    async def is_valid_token(self) -> bool:
        # The SDK obtains/renews its own token on each request.
        return True

    def is_cached_token_valid(self) -> bool:
        return True

    async def authenticate(self) -> None:
        return None

    def clear_tokens(self) -> None:
        self._client = None
