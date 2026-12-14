# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Inbound Bearer-token verification for remote (Streamable HTTP) mode.

Okta Agent Gateway calls this server with an OAuth 2.0 access token issued by an
Okta authorization server (ADR 0001 §3). This module plugs into the MCP SDK's
resource-server hook (``mcp.server.auth.provider.TokenVerifier``). The SDK's
``RequireAuthMiddleware`` calls :meth:`OktaJWTVerifier.verify_token` for every
request and answers ``401`` whenever it returns ``None``.

Every check here fails closed: any doubt means ``None``.
"""

from __future__ import annotations

from typing import Any

import anyio.to_thread
import jwt
from loguru import logger
from mcp.server.auth.provider import AccessToken, TokenVerifier

from okta_mcp_server.utils.runtime_config import InboundAuthConfig

#: Okta signs access tokens with RS256. Pinning the algorithm list blocks
#: ``alg=none`` and HS256-with-public-key confusion attacks.
_ALLOWED_ALGORITHMS = ["RS256"]

#: Small allowance for clock skew between Okta and the pod.
_LEEWAY_SECONDS = 30

#: Claims copied into ``AccessToken.claims`` for the audit log. Only identifiers, no PII.
_AUDIT_CLAIMS = ("iss", "cid", "uid", "act", "jti")


def _scopes_from_claims(claims: dict[str, Any]) -> list[str]:
    """Okta puts scopes in ``scp`` (a list). Fall back to RFC 9068 ``scope`` (a string)."""
    scp = claims.get("scp")
    if isinstance(scp, list):
        return [s for s in scp if isinstance(s, str)]
    scope = claims.get("scope")
    if isinstance(scope, str):
        return scope.split()
    return []


class OktaJWTVerifier(TokenVerifier):
    """Validate Okta-issued JWT access tokens against a fixed issuer and audience."""

    def __init__(self, config: InboundAuthConfig, jwks_client: Any | None = None) -> None:
        self._config = config
        # PyJWKClient caches the key set and refetches (rate-limited) on an
        # unknown ``kid``, which handles Okta key rotation without a restart.
        self._jwks_client = jwks_client or jwt.PyJWKClient(
            config.jwks_uri, cache_jwk_set=True, lifespan=300, timeout=10
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            # PyJWKClient uses blocking urllib for the JWKS fetch, so run it off
            # the event loop.
            return await anyio.to_thread.run_sync(self._verify_sync, token)
        except Exception as exc:
            # Never log the token itself, only the failure class.
            logger.warning(f"Inbound token rejected: {type(exc).__name__}")
            return None

    def _verify_sync(self, token: str) -> AccessToken | None:
        cfg = self._config

        header = jwt.get_unverified_header(token)
        if header.get("alg") not in _ALLOWED_ALGORITHMS:
            logger.warning("Inbound token rejected: disallowed alg")
            return None

        signing_key = self._jwks_client.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=_ALLOWED_ALGORITHMS,
            audience=cfg.audience,
            issuer=cfg.issuer,
            leeway=_LEEWAY_SECONDS,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )

        scopes = _scopes_from_claims(claims)
        missing = [s for s in cfg.required_scopes if s not in scopes]
        if missing:
            logger.warning(f"Inbound token rejected: missing scope(s) {missing}")
            return None

        client_id = claims.get("cid")
        if cfg.allowed_client_ids is not None and client_id not in cfg.allowed_client_ids:
            # The signature, issuer and audience already verified, so this cid is
            # Okta-asserted and not secret. Logging it lets the operator confirm
            # the gateway's client id when first setting the allowlist.
            logger.warning(f"Inbound token rejected: client id {client_id!r} not in allowlist")
            return None

        return AccessToken(
            token=token,
            client_id=str(client_id or ""),
            scopes=scopes,
            expires_at=int(claims["exp"]),
            resource=cfg.audience,
            subject=str(claims["sub"]),
            claims={k: claims[k] for k in _AUDIT_CLAIMS if k in claims},
        )
