# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Per-tool-call audit log (ADR 0001 §7).

In remote mode every Management API call is made as the *service app*, so
Okta's System Log cannot tell the human callers apart. This module writes one
structured log line per tool call that records **who** (the inbound token's
``sub`` / ``cid`` / ``uid``), **what** (tool name and argument *names*) and
**how it ended** (outcome and duration).

Argument **values** are never logged: search filters, logins and profile
fields are PII. The line is emitted through loguru with ``audit=True`` bound,
so a log pipeline can route it separately (``record["extra"]["audit"]``).
"""

from __future__ import annotations

import functools
import inspect
import time
from typing import Any, Callable

from loguru import logger
from mcp.server.auth.middleware.auth_context import get_access_token

#: Parameters that are plumbing, not caller input.
_SKIP_ARGS = {"ctx", "context"}


def _caller_identity() -> dict[str, Any]:
    """Identity from the verified inbound token, or ``local`` for stdio mode."""
    token = get_access_token()
    if token is None:
        return {"principal": "local"}
    claims = token.claims or {}
    return {
        "principal": "token",
        "sub": token.subject,
        "cid": token.client_id or None,
        "uid": claims.get("uid"),
        "act": claims.get("act"),
        "jti": claims.get("jti"),
    }


def classify_outcome(result: Any) -> str:
    """Map a tool's return value to ``ok`` / ``error`` without inspecting data values."""
    if isinstance(result, dict):
        if "error" in result or result.get("ok") is False:
            return "error"
    elif isinstance(result, list) and result and isinstance(result[0], dict) and "error" in result[0]:
        return "error"
    return "ok"


def emit_audit(tool: str, outcome: str, started: float, arg_names: list[str]) -> None:
    """Write one audit line. Never raises: auditing must not break a tool call."""
    try:
        logger.bind(audit=True).info(
            "audit tool_call",
            tool=tool,
            outcome=outcome,
            duration_ms=round((time.monotonic() - started) * 1000, 1),
            arg_names=sorted(arg_names),
            **_caller_identity(),
        )
    except Exception as exc:
        logger.error(f"Audit log write failed for tool '{tool}': {type(exc).__name__}")


def supplied_arg_names(fn: Callable, args: tuple, kwargs: dict) -> list[str]:
    """Names of the arguments the caller supplied (values deliberately dropped)."""
    try:
        bound = inspect.signature(fn).bind_partial(*args, **kwargs)
        return [name for name in bound.arguments if name not in _SKIP_ARGS]
    except Exception:
        return [k for k in kwargs if k not in _SKIP_ARGS]


def audited(fn: Callable) -> Callable:
    """Decorator for tools that have no ``@require_scopes`` (which audits itself)."""

    @functools.wraps(fn)
    async def wrapper(*args, **kwargs):
        started = time.monotonic()
        outcome = "exception"
        try:
            result = await fn(*args, **kwargs)
            outcome = classify_outcome(result)
            return result
        finally:
            # wrapper.__name__, read at call time, so a later rename of the
            # registered tool (scope stubs do this) is what gets logged.
            emit_audit(wrapper.__name__, outcome, started, supplied_arg_names(fn, args, kwargs))

    return wrapper
