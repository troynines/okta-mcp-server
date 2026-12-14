# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Shared helpers for remote-mode tests: a valid env, RSA keys and token minting."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ISSUER = "https://example.okta.com/oauth2/aus-test"
AUDIENCE = "api://okta-mcp"
PUBLIC_URL = "https://okta-mcp.example.com/mcp"
SCOPE = "okta-mcp.read"


def remote_env(**overrides: str) -> dict[str, str]:
    """A complete, valid remote-mode environment. Override or blank out keys per test."""
    env = {
        "OKTA_MCP_TRANSPORT": "streamable-http",
        "OKTA_MCP_HTTP_HOST": "0.0.0.0",
        "OKTA_MCP_HTTP_PORT": "8000",
        "OKTA_MCP_PUBLIC_URL": PUBLIC_URL,
        "OKTA_MCP_AUTH_ISSUER": ISSUER,
        "OKTA_MCP_AUTH_AUDIENCE": AUDIENCE,
        "OKTA_MCP_AUTH_REQUIRED_SCOPES": SCOPE,
    }
    env.update(overrides)
    return {k: v for k, v in env.items() if v is not None}


def new_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


@dataclass
class _SigningKey:
    key: Any


class FakeJWKClient:
    """Stands in for jwt.PyJWKClient: always returns the given public key."""

    def __init__(self, public_key: Any) -> None:
        self.public_key = public_key

    def get_signing_key_from_jwt(self, _token: str) -> _SigningKey:
        return _SigningKey(self.public_key)


def mint(key: rsa.RSAPrivateKey, *, alg: str = "RS256", drop: tuple[str, ...] = (), **claims: Any) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "admin@example.com",
        "cid": "0oa-gateway",
        "uid": "00u-admin",
        "scp": [SCOPE],
        "iat": now,
        "exp": now + 300,
        "jti": "AT.test",
    }
    payload.update(claims)
    for name in drop:
        payload.pop(name, None)
    return jwt.encode(payload, key, algorithm=alg, headers={"kid": "test-kid"})
