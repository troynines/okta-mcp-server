# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Okta Open Source MCP Server: a Python 3.13 MCP server (`mcp.server.fastmcp.FastMCP`) that exposes Okta Management API operations as MCP tools, built on the official `okta` Python SDK (pinned `okta==3.4.6`). Managed with `uv`.

**This fork is remote-only and read-only** (ADR 0001, ADR 0002). It serves Streamable HTTP behind Okta Agent Gateway. **Stdio is disabled**: `main()` exits unless `OKTA_MCP_TRANSPORT=streamable-http`, and the lifespan refuses to serve without the remote context, which blocks `mcp run`/`mcp dev`. Upstream stdio code (device flow, keyring, write tools, elicitation fallbacks, scope stubs) is kept but **unreachable**; keep it merge-compatible with upstream, and don't re-wire it without a superseding ADR.

This checkout is a **fork**: `origin` = `troynines/okta-mcp-server`, `upstream` = `okta/okta-mcp-server`. Default branch is `main` (CONTRIBUTING.md still says `master`, which is stale).

## Spec and decisions

`SPEC.md` (normative, RFC 2119) and `docs/adr/` cover this fork's remote read-only mode. Read them before changing transport, auth, read-only, audit, logging, pagination limits or deployment files. Tests cite spec sections in their docstrings (`SPEC §n`). The Okta-side setup is in `docs/okta-tenant-setup.md`; AKS manifests are in `deploy/k8s/` (with `REPLACE_` placeholders, checked by `check-placeholders.sh`).

## Commands

```bash
uv sync                                   # install deps (incl. dev group: pytest, pytest-asyncio, ruff)
uv run okta-mcp-server                    # remote only: needs OKTA_MCP_TRANSPORT=streamable-http + every var in README "Remote Read-Only Mode"
                                          # (unset/stdio transport -> exit 1 by design)

uv run pytest                             # full suite (~650 tests, ~1 min); no Okta org needed, all mocked
uv run pytest tests/test_policies.py                       # one file
uv run pytest tests/test_policies.py::TestClass::test_name # one test
uv run pytest -k "device_assurance"                        # by keyword

uv run ruff check <changed files>         # lint
BASE_SHA=$(git rev-parse origin/main) uv run python scripts/ruff_ratchet.py   # what CI's ruff-check runs: blocks only NEW findings
uv run ruff format <changed files>
```

**Ruff is not clean repo-wide** (hundreds of pre-existing findings, ~43 files unformatted), so CI uses a **ratchet**: `ruff-check.yml` runs `scripts/ruff_ratchet.py`, which checks only the Python files a PR changes and fails when a file gains findings of any rule versus the base branch, or when a new or previously formatted file is unformatted. The Okta license header is exempt from E501. Inherited debt doesn't block, but anything you add does, so fix it instead of arguing it's "pre-existing". Never run `ruff format .` or `ruff check --fix .` across the repo, because it buries the real change in an unrelated diff. This workflow file is fork-only; keep it on upstream syncs. Config: `.ruff.toml`, line length 119, rules F/E/I/RUF.

CircleCI (`.circleci/config.yml`) runs `uv run pytest tests/ -v` plus Snyk and ReversingLabs scans; that is upstream's CI and does not run for this fork. The `.bacon*` files are Okta-internal CI and are not usable locally. The fork's CI is GitHub Actions: `tests.yml` (pytest) and `container-scan.yml` (image build, UID/exit-code checks, and Trivy, which blocks fixable HIGH/CRITICAL CVEs). Actions are pinned by commit SHA; resolve a new SHA with `git ls-remote` and peel annotated tags (`^{}`).

## Architecture

### Startup sequence (`server.py`)
1. `main()` configures loguru (JSON to stderr, plus `OKTA_LOG_FILE` if set). It then **imports every tool module explicitly**. Importing a module is what registers its tools, because each module does `from okta_mcp_server.server import mcp` and decorates functions with `@mcp.tool()`. A new tool module must be added to this import list, or its tools never exist.
2. `utils/scope_stubs` is imported **last**. Upstream, it registers a `<resource>_<access>_scope_info` stub tool per missing scope; in remote mode it registers none.
3. `_start_remote()` builds `ServiceAuthManager`, then `prune_tools_by_scope()` **removes tools whose required scope isn't in `OKTA_SCOPES`**, then `enforce_read_only` and `verify_read_only` run. Removal uses the private `server._tool_manager` because FastMCP has no public removal API; `verify_read_only` re-checks through the public `list_tools()`. After that, `mcp.run(transport="streamable-http")` starts, and the lifespan only yields the pre-built context.

### Remote read-only mode (fork; the only permitted mode)
- `utils/runtime_config.py` reads and validates every mode variable. It is cached by `get_runtime_config()`, so tests call `.cache_clear()`, which the autouse fixture in `tests/conftest.py` already does. `server.py` reads it **at import**, because `FastMCP` validates `auth`/`token_verifier` in `__init__`.
- In stateless HTTP the SDK enters the lifespan **per request**. `_start_remote()` in `server.py` builds `_APP_CONTEXT` once (`ServiceAuthManager`, pruning, `enforce_read_only` + `verify_read_only`). The lifespan only yields it, and raises `TransportDisabledError` if it is missing.
- Read-only is an **allowlist** (`scope_guard.read_only_allowlist`): `.read` registry tools, `.read` stubs and `get_scope_status`, minus `LOCAL_SIDE_EFFECT_TOOLS`. A new read tool that writes files or has other host side effects must be added to that set.
- `@require_scopes` also writes the per-call audit line (`utils/audit.py`). Tools without it use `@audited`.
- Remote tests live in `tests/remote/`. `test_http_transport.py` drives the real SDK middleware in-process with `starlette.testclient`. `test_deployment_hardening.py` parses the Dockerfile, compose file and `deploy/k8s/*.yaml` against SPEC §10, so an edit that weakens them fails CI.
- Remote mode refuses `OKTA_LOG_LEVEL=DEBUG/TRACE` and `OKTA_LOG_FILE`. `paginate_all_results` clamps every `fetch_all` to `OKTA_MCP_MAX_PAGES` (default 10) via `runtime_config.max_fetch_pages()`, so a tool's own `max_pages` can only lower it.

### Scope model: two layers, one registry
- `utils/scope_registry.py` → `TOOL_SCOPE_REGISTRY` maps every tool name (= Python function name) to its minimum scope (`okta.<resource>.read|manage`). It is the single source of truth for startup pruning and for the stubs.
- `@require_scopes(...)` on each tool is the runtime second layer. It checks `manager.scopes` before the call and converts SDK `ForbiddenException`/`UnauthorizedException` into the canonical scope error.
- `tests/remote/test_registry_completeness.py` fails if a registered tool is missing from the registry (or the registry names a tool that no longer exists). When adding or renaming a tool, update `TOOL_SCOPE_REGISTRY`, the decorator scope, **and** the README "Scope → Tool mapping" table together.
- **Scope matching is exact-string.** Nothing expands `okta.X.manage` to cover `okta.X.read`, so `OKTA_SCOPES="okta.users.manage"` alone prunes `list_users`/`get_user`. Configure both `.read` and `.manage`. The README and the registry docstring now say so too.
- `get_scope_status` (in `server.py`) and the dynamically registered scope-info stubs need no scope and are not in the registry.

### Tool anatomy (decorator order matters)
```python
@mcp.tool()
@require_scopes("okta.groups.read", error_return_type="list")   # outermost guard
@validate_ids("group_id")                                       # rejects malformed Okta IDs (path-traversal/injection guard)
@json_response                                                  # innermost; MUST be directly above `async def`
async def get_group(group_id: str, ctx: Context = None) -> list:
    manager = ctx.request_context.lifespan_context.okta_auth_manager
    client = await get_okta_client(manager)                     # utils/client.py; token pulled from keyring
    result, response, err = await client.get_group(group_id)    # SDK returns (obj, resp, err) tuples
```
- `error_return_type` ("dict" or "list") must match the tool's own error-return shape.
- `@json_response` (`utils/serialization.py`) is the single JSON boundary. It normalizes SDK Pydantic models, enums, and transport objects through `to_jsonable`, and it **catches any exception**, returning an `{"ok": false, ...}` envelope with `isError=False`. Tracebacks are attached only when `OKTA_MCP_INCLUDE_RAW` is set. Use `none_body_error()` when the SDK returns a `None` body.
- Pagination: `utils/pagination.py` (`build_query_params`, `paginate_all_results`, `create_paginated_response`). List tools support `fetch_all` / `after` cursor and clamp `limit`. The bounds differ per tool (e.g. groups/policies/apps/logs 20–100, users 20–200, brands 1–200), so check the endpoint before copying.
- Local-file inputs (theme images, custom-domain private keys) must go through `validate_file_path`, which is restricted to `OKTA_MCP_ALLOWED_KEY_DIRS`.

### Destructive operations
Deletes and deactivations call `elicit_or_fallback()` (`utils/elicitation.py`) with prompt text from `utils/messages.py`. If the client supports MCP elicitation, the user gets a confirm form. Otherwise:
- group/application delete and the customization tools return a confirmation-required payload and do not proceed. Only groups and apps have a follow-up tool (the deprecated `confirm_delete_group` / `confirm_delete_application`);
- users, policies, device assurance, and `deactivate_application` pass `auto_confirm_on_fallback=True`, which proceeds **without confirmation** on non-elicitation clients (this preserves pre-elicitation behavior). Be deliberate about which mode a new destructive tool uses.

### Okta SDK quirks and patches
The pinned SDK's generated Pydantic types sometimes contradict the real API payloads. The SDK's `response_deserialize()` then **raises** the `ValidationError` instead of returning it in `err`, so `if err:` branches never run. The established fix is to widen the offending field at import time and rebuild the model schema. Examples: `LogSecurityContext.user_behaviors` in `tools/system_logs/system_logs.py`, `DevicePostureChecks.include` in `tools/device_assurance/device_assurance.py`. Follow the same pattern. Also watch for full-`PUT` replace endpoints that would silently drop fields the input model can't express (see the v1.1.8 CHANGELOG entry on `replace_device_assurance_policy`).

### Auth
- **Live path:** `utils/auth/service_auth.py`, the Okta SDK's `PrivateKey` mode. The key comes from `OKTA_PRIVATE_KEY_FILE`, with one cached client, `requestTimeout=30` and `dpopEnabled=True` (DPoP-bound tokens; the proof key lives in memory). Scope checks read `ServiceAuthManager.scopes`, which is `OKTA_SCOPES` and must contain `.read` scopes only.
- **Inbound:** `utils/auth/token_verifier.py` validates the gateway's JWT on every request.
- **Dormant (upstream):** `utils/auth/auth_manager.py` holds the device flow, upstream Private Key JWT and keyring code. It is unreachable here but its unit tests still run; keep it merge-compatible.

## Tests
- `tests/conftest.py` provides `FakeOktaAuthManager`, `FakeLifespanContext`, and a `_build_ctx(...)` fake `Context` (toggle elicitation support, set `ctx.elicit` results). Tool tests patch the SDK client at the module where the tool imports it, e.g. `@patch("okta_mcp_server.tools.policies.policies.get_okta_client")`.
- Elicitation flows have their own suite in `tests/elicitation/`.
- For a destructive or replace path, assert the SDK method was **not called** when the operation should be refused. A return-value assertion alone won't catch a request that still fired.

## Conventions
- Conventional Commits with scopes, e.g. `fix(policies,customization): ...`, `feat(users): ...`.
- Every source file starts with the Okta Apache-2.0 license header. Copy it from an existing file.
- `CHANGELOG.md` is detailed. Each fix records root cause, blast radius, and verification. Dependency security floors for transitive packages go in `[tool.uv] constraint-dependencies` in `pyproject.toml`, not in `dependencies`.
- When tools are added or changed, update the README "Supported Tools" section and the scope mapping table.
