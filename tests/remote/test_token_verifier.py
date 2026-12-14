# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Inbound token verification: every failure mode returns None (SPEC §3, ADR 0001)."""

from __future__ import annotations

import time

import jwt
import pytest

from okta_mcp_server.utils.auth.token_verifier import OktaJWTVerifier
from okta_mcp_server.utils.runtime_config import load_runtime_config
from tests.remote.helpers import FakeJWKClient, mint, new_rsa_key, remote_env

KEY = new_rsa_key()
OTHER_KEY = new_rsa_key()


def _verifier(**env_overrides: str) -> OktaJWTVerifier:
    cfg = load_runtime_config(remote_env(**env_overrides)).auth
    return OktaJWTVerifier(cfg, jwks_client=FakeJWKClient(KEY.public_key()))


@pytest.mark.asyncio
async def test_valid_token_accepted_with_identity():
    token = mint(KEY)
    result = await _verifier().verify_token(token)
    assert result is not None
    assert result.subject == "admin@example.com"
    assert result.client_id == "0oa-gateway"
    assert result.scopes == ["okta-mcp.read"]
    assert result.claims["uid"] == "00u-admin"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "claims",
    [
        {"iss": "https://evil.okta.com/oauth2/aus-test"},
        {"aud": "api://something-else"},
        {"exp": int(time.time()) - 3600, "iat": int(time.time()) - 7200},
        {"nbf": int(time.time()) + 3600},
        {"scp": ["okta-mcp.other"]},
        {"scp": []},
    ],
    ids=["wrong-iss", "wrong-aud", "expired", "not-yet-valid", "wrong-scope", "no-scope"],
)
async def test_bad_claims_rejected(claims):
    assert await _verifier().verify_token(mint(KEY, **claims)) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("claim", ["exp", "iat", "sub", "iss", "aud"])
async def test_missing_required_claim_rejected(claim):
    assert await _verifier().verify_token(mint(KEY, drop=(claim,))) is None


@pytest.mark.asyncio
async def test_signature_from_other_key_rejected():
    assert await _verifier().verify_token(mint(OTHER_KEY)) is None


@pytest.mark.asyncio
async def test_alg_none_rejected():
    token = jwt.encode({"sub": "x"}, key=None, algorithm="none")
    assert await _verifier().verify_token(token) is None


@pytest.mark.asyncio
async def test_hs256_key_confusion_rejected():
    secret = "a-shared-secret-that-is-long-enough!!"
    token = jwt.encode({"sub": "x", "iss": "i", "aud": "a"}, secret, algorithm="HS256")
    assert await _verifier().verify_token(token) is None


@pytest.mark.asyncio
async def test_garbage_rejected():
    assert await _verifier().verify_token("not-a-jwt") is None


@pytest.mark.asyncio
async def test_client_id_allowlist_enforced():
    verifier = _verifier(OKTA_MCP_AUTH_ALLOWED_CLIENT_IDS="0oa-gateway")
    assert await verifier.verify_token(mint(KEY)) is not None
    assert await verifier.verify_token(mint(KEY, cid="0oa-attacker")) is None


@pytest.mark.asyncio
async def test_rfc9068_scope_string_supported():
    assert await _verifier().verify_token(mint(KEY, drop=("scp",), scope="okta-mcp.read")) is not None


@pytest.mark.asyncio
async def test_jwks_failure_rejects(monkeypatch):
    class Broken:
        def get_signing_key_from_jwt(self, _t):
            raise jwt.PyJWKClientError("unreachable")

    cfg = load_runtime_config(remote_env()).auth
    assert await OktaJWTVerifier(cfg, jwks_client=Broken()).verify_token(mint(KEY)) is None


@pytest.mark.asyncio
async def test_refused_client_id_logged_but_token_never_logged():
    """SPEC §9.3 / §3.6: the verified cid helps set the allowlist; the token stays out of logs."""
    from loguru import logger

    messages: list[str] = []
    sink_id = logger.add(lambda m: messages.append(str(m)), level="DEBUG")
    try:
        token = mint(KEY, cid="0oa-unlisted")
        assert await _verifier(OKTA_MCP_AUTH_ALLOWED_CLIENT_IDS="0oa-gateway").verify_token(token) is None
    finally:
        logger.remove(sink_id)
    logged = "".join(messages)
    assert "0oa-unlisted" in logged
    assert token not in logged
    assert token.split(".")[1] not in logged  # not even the payload segment
