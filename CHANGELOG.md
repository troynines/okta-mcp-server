# Changelog
All notable changes to this project will be documented in this file.

## Unreleased (fork)

### Changed
- **The stdio transport is disabled; the server is remote-only** ([ADR 0002](docs/adr/0002-disable-stdio-transport.md), supersedes ADR 0001 Decision 1). `okta-mcp-server` exits with code 1 unless `OKTA_MCP_TRANSPORT=streamable-http`. The lifespan refuses to serve without the remote context, which also blocks `mcp run`/`mcp dev`, which bypass `main()`. It never falls back to the device flow or keyring. The stdio code stays in the tree, unreachable, for upstream compatibility.
- The Dockerfile no longer sets `PYTHON_KEYRING_BACKEND=keyrings.alt.file.PlaintextKeyring`.
- **Dockerfile rebuilt as a hardened multi-stage image** (ADR 0003, SPEC §10.1). `uv` stays in the builder stage. Dependencies come from `uv.lock` (`--frozen --no-dev`) and the project is installed non-editable. The image runs as fixed UID/GID `10001` and the code is root-owned. Bytecode is precompiled, so it runs on a read-only root filesystem. `pip` is removed, Debian security updates are applied, and the base is bumped to a current `python:3.13-slim` digest. A Trivy scan of the old base found 59 fixable HIGH/CRITICAL OS CVEs; the new image has none.
- **`docker-compose.yml` replaced** with a local harness for remote mode. The old file was for stdio and broke once stdio was disabled. Every required variable uses `${VAR:?}`, the key is a compose secret (file), the port is published on `127.0.0.1` only, and the container runs `read_only` with `cap_drop: ALL` and `no-new-privileges`.
- The Dockerfile no longer has a `# syntax=docker/dockerfile:1` line. It pulled an unpinned BuildKit frontend image at build time.
- **`ruff-check` CI is now a ratchet** (`scripts/ruff_ratchet.py`, tests in `tests/ci/`). Root cause: upstream's workflow ran ruff over the whole repo, which has always failed (382 inherited findings), so the check was permanently red and ignored. It now fails only on findings a PR adds, per changed file and rule, compared with the base branch, and on new or previously formatted files left unformatted. The license header is exempt from E501. Blast radius: CI only, nothing ships in the image. Verification: tests prove it fails on a planted finding and on unformatted new files, passes on untouched legacy debt, fails closed without a base commit, and escapes PR-controlled file names in annotations; a mutation of the comparison breaks 4 tests. The workflow is SHA-pinned, `contents: read`, with no approval environment, since `pull_request` runs get no secrets.
- Fixed the one new lint finding the ratchet caught on this branch: an `E402` from a late import added to `applications.py` (moved into the top import block).
- `.env.example` rewritten for remote mode as a docker compose template. It holds placeholders only, takes the private key as a host path (`OKTA_PRIVATE_KEY_PATH`) rather than a value, and lists the variables remote mode refuses (`OKTA_LOG_FILE`, `OKTA_PRIVATE_KEY`) or that should stay unset (`OKTA_MCP_INCLUDE_RAW`).
- `.dockerignore` excludes `.env*`, `*.pem`/`*.key`, `deploy/` and `docs/`; `.gitignore` excludes private-key files.
- **Remote mode refuses `OKTA_LOG_LEVEL=DEBUG`/`TRACE` and `OKTA_LOG_FILE`** (SPEC §9.1). The MCP SDK's log level is pinned to the validated level.
- **`fetch_all` is capped deployment-wide** by `OKTA_MCP_MAX_PAGES` (default 10, range 1–500), enforced in `paginate_all_results` (SPEC §9.2). Upstream allowed 500 pages per call. `list_catalog_apps`, which has its own pagination loop, applies the same cap. The internal duplicate-check loops in three write tools are exempt, because those tools are never exposed in read-only mode.
- **Okta Management API tokens are DPoP-bound** (`dpopEnabled: True`, SPEC §5.5). The service app must have "Require DPoP header in token requests" enabled (see `docs/okta-tenant-setup.md`).
- A token that is validly signed but refused by the `cid` allowlist now logs that `cid`, so the gateway's client id can be found when the allowlist is first set (SPEC §9.3).
- The upstream stdio-lifespan tests are replaced by tests that the lifespan and entry point refuse stdio.

### Added
- **Remote, read-only Streamable HTTP mode** for use behind Okta Agent Gateway (`OKTA_MCP_TRANSPORT=streamable-http`). The design is in `docs/adr/0001-remote-read-only-transport.md` and the requirements are in `SPEC.md`.
  - **Inbound auth**: Okta JWTs are validated through the MCP SDK's `TokenVerifier` hook (`utils/auth/token_verifier.py`). The RS256 signature is checked against the JWKS, along with `iss`/`aud`/`exp`/`nbf`, the required `scp`, and an optional `cid` allowlist. A missing or invalid token gets `401` with RFC 9728 metadata.
  - **Fail-closed config** (`utils/runtime_config.py`): every security-relevant value is required, and `http://` URLs, embedded credentials and unrecognised booleans are refused.
  - **Mandatory read-only allowlist**: startup refuses non-`.read` Okta scopes. Tools outside the allowlist are removed, including unregistered ones. The public `list_tools()` result is re-checked so a change to FastMCP's private `_tool_manager` aborts startup instead of failing open. `@require_scopes` also refuses write scopes at call time.
  - **Service credential** (`utils/auth/service_auth.py`) uses the Okta SDK's `PrivateKey` mode with the key read from `OKTA_PRIVATE_KEY_FILE`. One cached client per process. No keyring or device flow.
  - **Audit log** (`utils/audit.py`): one `audit=True` record per tool call with token `sub`/`cid`/`uid`, tool, outcome and duration. Only argument names are logged, never values.
  - DNS-rebinding protection pinned to the public host; browser `Origin`s are rejected; unauthenticated `GET /healthz`.
  - The Okta SDK client sets `requestTimeout` explicitly (30 s). The SDK default of 0 means **no timeout**.
  - No scope-info stubs in remote mode: remote callers cannot change the server's scopes. The stub code is also wrapped with `@audited`.
- Registry-completeness test: every registered tool must have a declared scope.
- **AKS manifests** in `deploy/k8s/`: Pod Security `restricted` namespace, Workload Identity service account, Key Vault Secrets Store CSI mount for the key, hardened deployment, ClusterIP service, TLS ingress for `/mcp` only, default-deny NetworkPolicy, PDB, and kustomization with a digest-pinned image. `check-placeholders.sh` refuses to continue while any `REPLACE_` value remains. Validated with `kubeconform -strict` (including the `SecretProviderClass` CRD schema).
- `tests/remote/test_deployment_hardening.py`: CI checks the Dockerfile, compose file and manifests against SPEC §10.
- GitHub Actions: `tests.yml` (pytest) and `container-scan.yml` (build, runtime-invariant checks, and Trivy pinned to v0.77.0 with `exit-code 1` on fixable HIGH/CRITICAL or secrets, rescanned weekly). Actions are pinned to commit SHAs and the workflow token is `contents: read`.
- **ADR 0004 (Proposed): Okta decides per-person tool access** through an `okta_mcp_groups` claim, with a no-write floor that stays fixed in code. It includes an assessment of Cross App Access / ID-JAG, which is not used: Agent Gateway uses brokered-consent STS, and ID-JAG can't target the Okta Management API. There's a design doc in `docs/superpowers/specs/`. Code is gated on the preview-org spike now described in the runbook.
- Runbook: corrected the Agent Gateway token flow. The server receives a token that the gateway gets from the `okta-mcp` authorization server through STS token exchange. It is not Claude Code's own token.
- Docs: `docs/okta-tenant-setup.md` (Okta runbook), `deploy/k8s/README.md` (deploy steps plus Log Analytics audit queries and alerts), ADR 0003, SPEC §5.5, §9 and §10.
- `SECURITY.md` threat model.

### Fixed
- In stateless HTTP mode the MCP SDK enters the lifespan **on every request**. Authentication and pruning now run once per process and the lifespan reuses the context.
- **`export_users_csv` was missing from `TOOL_SCOPE_REGISTRY` and had no `@require_scopes`**, so it was never scope-pruned or audited. It is now registered (`okta.users.read`) and guarded, and it is excluded from read-only mode because it writes a file at a caller-chosen path. The arbitrary-path write itself is still open (see `SECURITY.md`).
- `OKTA_ORG_URL` with `http://`, a path or credentials is now refused. Previously `http://x` became `https://http://x`.
- The four OAuth `requests.post` calls in `auth_manager.py` now have timeouts.
- `okta_mcp_server.main()` no longer raises `ValueError` on shutdown. It used to pass `None` to `asyncio.run`.
- Docs: `okta.X.manage` does **not** enable `okta.X.read` tools (matching is exact). The README and the registry docstring said otherwise.

### Dependencies
- Dev group: `pyyaml>=6.0.3`, declared explicitly. It was already in the lock file transitively; the deployment-hardening tests use it.
- `pyjwt[crypto]>=2.15.1` is now a declared dependency, since it is imported directly. The lock resolves the same 79 packages with no version changes.

## v1.1.8

### Fixed
- **Device Assurance tools now work with Advanced Posture Checks**. For any org with at least one Device Assurance Policy using Okta's Advanced Posture Checks feature, **all five** Device Assurance tools were unusable. The Okta SDK types `DevicePostureChecks.include` as `List[StrictStr]` while the API returns `List[dict]` (e.g. `{"variableName": "crowdstrike_zta_score", "operator": "GTE", "value": "70"}`) — the SDK's own field description already documents it as "an array of key value pairs", so the generated type contradicts the documented contract.
  - The failure occurred inside the SDK's `response_deserialize()`, which uses `try`/`finally` with no `except`, so the `ValidationError` was **raised** rather than returned. Each tool's `policy, resp, err = await okta_client.get_...()` line never completed, `err` was never assigned, and the `if err:` branch was unreachable.
  - One root cause disabled everything: `list_device_assurance_policies` returned **no policies at all** (the list is validated atomically, so a single affected policy failed the whole response), which in turn blocked `get_` (name→ID resolution needs a fresh list), `replace_` (performs an internal `get_` for its before/after diff), and `delete_` (needs an ID that could no longer be discovered).
  - Fixed by relaxing `DevicePostureChecks.include` to `Optional[List[Any]]` at import time and forcing a Pydantic schema rebuild, following the existing precedent for `LogSecurityContext.user_behaviors` in `tools/system_logs/system_logs.py`. The widening is shape-agnostic, so it does not depend on the exact object shape Okta returns, and the legacy string form continues to deserialize.
  - Only the leaf `DevicePostureChecks` class is rebuilt, which is sufficient: the five platform subclasses do not annotate the field with that type — each delegates at runtime inside its own `from_dict` via `DevicePostureChecks.from_dict(...)`, so no parent core schema caches the old annotation. Verified on all five platforms (MACOS, WINDOWS, IOS, ANDROID, CHROMEOS), including when every parent schema is pre-built before the patch runs.

### Security
- Cleared all **28 open Dependabot security alerts** (2 critical, 11 high, 14 medium, 1 low) in a single re-resolve. Four of the five affected packages are transitive, so their floors were raised in `[tool.uv] constraint-dependencies` — the same approach as v1.1.5 and v1.1.7, which bounds a package without declaring it a direct dependency and keeps the floor durable against a future `uv lock`:

  | Floor | Locked | Reached via | Alerts |
  | --- | --- | --- | --- |
  | `pyjwt>=2.15.1` | 2.13.0 → **2.15.1** | `mcp[crypto]`, `okta`; also imported by `utils/auth/auth_manager.py` | 15, incl. `CVE-2026-102268` (critical) |
  | `aiohttp>=3.14.5` | 3.14.3 → **3.14.5** | `okta` (its async HTTP layer) | 8 |
  | `urllib3>=2.8.0` | 2.7.0 → **2.8.0** | `requests` ← `okta`, and our own `requests` dep | 3 |
  | `certifi>=2026.10.23` | 2025.4.26 → **2026.10.23** | `requests`, `httpx`/`httpcore` ← `mcp` | 1, `GHSA-6q48-6c7w-9gw2` (critical) |

  Also updates `yarl` 1.20.0 → **1.25.1** (pulled by `aiohttp`). Locked graph stays at 79 packages; no source changes; suite passes unchanged (**558 tests**).
- Two advisories have misleading alert metadata:
  - **`GHSA-gvp8-978c-rx2q`** (`CVE-2026-103001`, PyJWT) reports no patched version upstream, but 2.15.1 does fix it — verified behaviourally: `jwt.decode()` no longer mutates a caller-supplied `options` dict. This server was never exposed regardless, since `_token_is_unexpired` passes a fresh literal dict per call and never reuses one, which the advisory requires.
  - **`GHSA-84m7-p3x7-pcfv`** (MCP Python SDK) is unbounded session accumulation in the **Streamable HTTP** transport. This server is **stdio-only** (`server.py` calls bare `mcp.run()`), so it was never exposed — the bump is hygiene, not remediation.
- **Prevented silent destruction of Advanced Posture Checks on replace.** `replace_device_assurance_policy` builds its request body solely from `PolicyDataInput`, which is `extra="forbid"` with six fields and cannot express `devicePostureChecks`. Because the Okta API treats the request as a full `PUT` replacement, completing it would have **permanently removed** a customer's posture checks server-side. Until now the deserialization failure above was the only thing preventing this, so fixing the read path in isolation would have converted a loud failure into silent data loss. `replace_` now detects Advanced Posture Checks on the target policy and refuses before issuing the `PUT`, returning `replacement_performed: false` with an actionable message. A regression test asserts the Okta client's replace method is **never called** — a return-value assertion alone would not catch a `PUT` that still fired.

### Improvements
- Raised the `mcp[cli]` floor from **1.28.1 → 1.30.0** in `[project] dependencies`, retaining the `<2.0.0` major cap. Unlike the transitive floors above, `mcp` is a declared dependency, so this bump also reaches PyPI consumers. Verified against a real 1.30.0 install: all six imported symbols still resolve, `lifespan=` remains a `FastMCP.__init__` parameter, and the private `_tool_manager` API that `utils/scope_guard.py` uses for startup pruning still works (exercised end-to-end — 129 tools registered, 103 pruned, 26 enabled).
  - Future change, deliberately not included: 1.30.0 adds a **public `remove_tool()`**, which would resolve the standing TODO in `utils/scope_guard.py` about using the private `_tool_manager`. It alters the scope-pruning path, so it belongs in its own change rather than a security bump.
- Bumped the `Version` label in the `Dockerfile` to **1.1.8**.
- `create_device_assurance_policy` / `replace_device_assurance_policy` now return a readable "not supported — configure in the Admin Console" message when `devicePostureChecks` is supplied in `policy_data`, instead of the raw Pydantic `extra_forbidden` dump. Implemented as a `model_validator(mode="before")` on `PolicyDataInput`, matching the existing `reject_os_version` pattern, so one guard covers both tools.
- Read responses for policies using Advanced Posture Checks now carry an `advanced_posture_checks` advisory (`present`, `write_operations_supported`, `message`) so the calling model explains that write operations are unavailable rather than attempting one that will be refused. Added inside `_enrich_policy_with_attribute_status()`, already the shared funnel for every read path.
- `get_device_assurance_policy` and `list_device_assurance_policies` now catch `ValidationError` specifically and return an actionable error rather than a raw Pydantic dump — a safeguard for *other* future SDK model mismatches, since the annotation patch above fixes only this one field.
- Added 22 tests to `tests/test_device_assurance.py` covering advanced-policy deserialization on all five platforms, the legacy string-form regression, mixed-policy listing, the replace refusal (including that no `PUT` is issued), the friendly create/replace rejection, the read-path advisory, and the `ValidationError` safeguard. Suite total: **558 → 576 tests**, all passing.

### Known limitations
- Creating or modifying `devicePostureChecks` through this server is **not supported** — it is read-only. Supporting it on the write path requires a nested input schema for the posture-check structure, which depends on the authoritative shape being documented. Use the Okta Admin Console (Security → Device Assurance) to configure them.
- Upstream SDK bug still to be filed: `DevicePostureChecks.include` should be typed `List[Dict[str, Any]]` or a nested model rather than `List[StrictStr]`. Once fixed upstream the local patch can be removed.

### Bug Fixes
- Fixed `replace_email_customization` rejecting a replace of the default customization with **E0000185** when `is_default` was omitted. The PUT is a full replace and the SDK leaves `None` fields out of the body, so an omitted `isDefault` reached Okta as `false` — and a template must always keep one default. When `is_default` is not passed, the tool now reads the customization first and carries its current value; an explicit `True` / `False` is sent unchanged with no extra request.

### Bug Fixes
- `create_policy_rule` / `update_policy_rule`: `rule_data.type` is now validated before any API call. A missing or unknown value previously surfaced as the SDK's cryptic "failed to lookup discriminator value" error; it now returns an actionable message listing the 9 valid rule types and the policy → rule type mapping (`OKTA_SIGN_ON` policies take `SIGN_ON` rules). `type` is also matched case-insensitively, so `"password"` now works. Docstrings mark `type` as required, add `PASSWORD` / `SIGN_ON` / `ACCESS_POLICY` examples, and state that `update_policy_rule` is a full replace.
- `replace_customized_sign_in_page` / `replace_preview_sign_in_page`: `widget_customizations={}` (or a dict with no recognised fields) is now rejected with a clear message before any API call — Okta rejects an empty object ("cannot be left blank"), and the old docstring wrongly said `{}` kept all defaults. Omitting `widget_customizations` now keeps the page's current widget customizations instead of leaving the field out of the request; if there are none to keep, the tool says so rather than sending an invalid request.
- `create_policy_rule` / `update_policy_rule`: `rule_data.status` is now applied instead of being silently ignored. Okta disregards `status` in a rule create or replace body, so a rule requested as `INACTIVE` came back `ACTIVE`. Create now passes `activate=false` when `INACTIVE` is requested; update follows the replace with `activate_policy_rule` / `deactivate_policy_rule` when the status differs and returns the re-fetched rule. Deactivating asks for the same confirmation as `deactivate_policy_rule`; if it isn't given, the rule is replaced but keeps its status. If the final status still doesn't match, the rule is returned with a `warning` naming the requested and actual status. `status` is matched case-insensitively, and a value other than `ACTIVE` / `INACTIVE` is rejected before any API call.

### Documentation
- Scope note: `[tool.uv] constraint-dependencies` is uv-specific config and is **not** carried in published wheel metadata, so PyPI installs (`uvx`, `pipx`, `pip`) resolve fresh from `[project] dependencies` and do not inherit the transitive floors above. Those protect the Docker image, CI, and repo-based installs; closing the gap for PyPI consumers needs the upstream bumps in `okta` (`aiohttp`, `PyJWT`, `requests`).

## v1.1.7

### Security
- Raised transitive dependency floors in `[tool.uv] constraint-dependencies` to clear four Dependabot security advisories against pinned entries in `uv.lock` ([#121](https://github.com/okta/okta-mcp-server/pull/121)). None of the flagged packages are declared in `[project] dependencies` — they are pulled in through our direct deps — so the fix follows the v1.1.5 pattern of bounding transitive packages via `constraint-dependencies` and re-resolving once, making the floor durable against a future `uv lock` regression:
  - `aiohttp>=3.14.3` — reached via `okta` (its async HTTP layer).
  - `anyio>=4.15.1` — reached via `mcp` directly, and transitively through `httpx`, `starlette`, and `sse-starlette`.
  - `pygments>=2.21.0` — reached via `rich` ← `typer` ← `mcp[cli]` (ships in the runtime image); also a `pytest` dependency in the dev group.
  - `cryptography>=50.0.0` (was `>=48.0.1`) — reached via `jwcrypto` ← `okta` and `pyjwt[crypto]` ← `mcp`.
  - Re-resolving updates `aiohttp` 3.14.1 → 3.14.3, `anyio` 4.9.0 → 4.15.1, `cryptography` 49.0.0 → 50.0.1, and `pygments` 2.19.1 → 2.21.0. Also drops `sniffio` 1.3.1 (no longer required by `anyio` ≥ 4.15), taking the locked graph from 77 → 76 packages. No source changes; full test suite passes unchanged.

### Improvements
- Upgraded the Okta Python SDK from **3.4.4 → 3.4.6** to pick up two upstream spec fixes:
  - **3.4.6** ([okta-sdk-python#580](https://github.com/okta/okta-sdk-python/pull/580)) — relaxed the last five over-strict `required` boolean constraints on `SamlApplicationSettingsSignOn` (`allowMultipleAcsEndpoints`, `assertionSigned`, `honorForceAuthn`, `requestCompressed`, `responseSigned`). App Catalog / OIN SAML applications legitimately omit these on `GET`, so a single such app was raising `ValidationError` and failing entire paginated pages of `list_applications`. Completes the read-side fix started in SDK 3.4.3. Directly benefits the `list_applications` MCP tool and the new OIN catalog tools shipped in v1.1.6.
  - **3.4.5** ([okta-sdk-python#575](https://github.com/okta/okta-sdk-python/pull/575)) — resolved a name collision where OpenAPI Generator promoted the inline `User.type` object into a `UserType` class that shadowed the real `components/schemas/UserType`, causing `/api/v1/meta/types/user/*` responses to silently drop every field except `id`. The spec now defines a dedicated `UserTypeRef` for `User.type` and `UserType` carries its full field set (`name`, `displayName`, `description`, `created`, `createdBy`, `default`, `lastUpdated`, `lastUpdatedBy`, `_links`). Note: the Python-level type of `User.type` changed from `UserType` to `UserTypeRef` upstream, but wire-format JSON is unchanged and no MCP tool relies on the Python type annotation, so tool signatures and response shapes are unaffected.
  - Full test suite passes unchanged.

## v1.1.6

### Features
- Added `list_user_groups` to list every group a given user is a member of ([#115](https://github.com/okta/okta-mcp-server/pull/115)). The Okta endpoint returns the user's full group membership in a single response and does not paginate, so the tool exposes no pagination parameters — use `list_groups` for an org-wide listing. Introduces a new **User Resources** tool family at `tools/user_resources/`.
- Added Okta Integration Network (OIN) catalog tools — `list_catalog_apps` and `get_catalog_app` (`okta.apps.read`) to browse the catalog and read an app definition with its provisioning schema, plus `install_oin_app` (`okta.apps.manage`) to install an instance ([#75](https://github.com/okta/okta-mcp-server/pull/75)). Outbound SCIM provisioning only works on an instance of a provisioning-capable catalog app: the capability is fixed by the catalog definition at install time and cannot be added to a plain custom SAML/OIDC app afterwards. `create_application` cannot install one because the typed SDK strips the catalog `name` key from the request body, so `install_oin_app` issues the request directly.

### Improvements
- `list_catalog_apps` supports `q` keyword filtering and `after` / `limit` / `fetch_all` pagination against an endpoint that paginates (default page size **20**) but, unlike the rest of the Okta API, sends no `Link: rel="next"` header — the cursor is synthesized from the last entry's catalog `name`, `fetch_all` dedups by name so a misbehaving cursor cannot duplicate entries or loop, and an early stop reports `stopped_early` with a resume cursor instead of implying the walk completed ([#75](https://github.com/okta/okta-mcp-server/pull/75)).
- Added `tests/test_oin_catalog.py` (18 tests) and `tests/test_user_resources.py` (9 tests). Suite total: **529 → 556 tests**, all passing.

### Documentation
- Documented the four new tools in the README supported-tools tables and scope matrix. Tool total: **109 → 113**.

## v1.1.5

### Security
- Bumped vulnerable dependencies and pinned the Docker base images by digest to raise the Docker Scout health score of the published `mcp/okta-mcp-server` image ([#94](https://github.com/okta/okta-mcp-server/pull/94)):
  - Raised the `mcp[cli]` SDK floor to **1.28.1**.
  - Added `[tool.uv]` `constraint-dependencies` floors for `urllib3>=2.7.0`, `cryptography>=48.0.1`, `starlette>=1.3.1`, `python-multipart>=0.0.31`, `click>=8.3.3`, `jaraco.context>=6.1.0`, `python-dotenv>=1.2.2`, and `idna>=3.15` to close the CVEs Docker Scout flagged transitively.
  - Pinned both Dockerfile base images by digest for reproducibility: `python:3.13-slim` and `ghcr.io/astral-sh/uv:0.11.31` (uv 0.11.31 carries the quick-xml 0.41.0 fix for RUSTSEC-2026-0194/0195).
  - Result: Docker Scout Critical/High/Medium dropped from 1/21/13 to only the residual base-image `perl` CVEs (no upstream fix available yet). All 529 existing tests pass unchanged.

### Improvements
- Upgraded the `pytest` dev dependency floor to **9.0.3**.

### Documentation
- Updated the logo thumbnail image ([#97](https://github.com/okta/okta-mcp-server/pull/97)).

## v1.1.4

### Documentation
- Renamed the self-hosted server to **"Okta Open Source MCP Server"** and updated all existing references from "Okta MCP Server" to "Okta Open Source MCP Server" ([#91](https://github.com/okta/okta-mcp-server/pull/91)).

### Bug Fixes
- Standardized MCP tool responses to valid JSON per RFC 8259 across all 109 tools; fixes [#14](https://github.com/okta/okta-mcp-server/issues/14). Tool responses no longer leak raw Python `repr` for `ApplicationSignOnMode.SAML_2_0`, `OktaAPIResponse` objects, SDK tuples, or other non-JSON types.
- Standardized error return shape for `@validate_ids` / `@validate_os_version_params` and every tool that previously emitted `[f"Error: {e}"]` — errors are now returned as `[{"error": "..."}]` / `[{"exception": "..."}]` so callers always parse valid JSON.
- Fixed `create_custom_domain` and `create_email_domain` to handle Okta's 204 / empty-body response by refetching the newly created resource via `list_custom_domains` / `list_email_domains`. FQDN comparison is case-insensitive per RFC 1035, applied consistently across **both** the pre-create duplicate check and the post-create refetch lookup in **both** tools (all four comparisons were audited; the email-domains fallback and both modules' duplicate-check loops were previously case-sensitive).
- Fixed the `create_email_customization` duplicate-language pre-check in `custom_templates.py` to compare BCP 47 (RFC 5646) language tags case-insensitively, matching the FQDN fix above.
- Extended the `(None, response, None)` empty-body guard — previously applied only to the customization tool family — to every other `get_*`/`create_*`/`update_*`/`replace_*`/`verify_*` tool that unpacks an Okta SDK 3-tuple and dereferences the result: `applications.py` (`get_application`, `create_application`, `update_application`), `groups.py` (`get_group`, `create_group`, `update_group`), `users.py` (`get_user`, `create_user`, `update_user`), `policies.py` (all 6 of `get_policy`, `create_policy`, `update_policy`, `get_policy_rule`, `create_policy_rule`, `update_policy_rule`), `device_assurance.py` (`get_device_assurance_policy`, `create_device_assurance_policy`, `replace_device_assurance_policy` — the latter two previously returned bare `None` instead of an error dict), and `custom_domains.py` (`verify_custom_domain`). Two of these (`groups.create_group`, `users.create_user`) previously crashed with an unguarded `AttributeError` on `group.id` / `user.id` when the SDK quirk fired, masked into a confusing `{"exception": "'NoneType' object has no attribute 'id'"}`.
- Fixed the dynamically-registered scope-info stub tools in `utils/scope_stubs.py` (registered via `mcp.tool()(stub_fn)` rather than `@mcp.tool()` decorator syntax) to also pass through `@json_response` — previously the only MCP-tool-registered callables in the server that bypassed the single JSON boundary.

### Improvements
- Added `okta_mcp_server.utils.serialization` as the single normalization boundary for tool returns. `to_jsonable()` flattens Pydantic v2 models (`model_dump(by_alias=True, exclude_none=True, mode="json")`), Okta SDK v2 models (`to_dict()`), `Enum` values (`.value`), and drops transport-only `OktaAPIResponse` / `ApiResponse` objects. `Enum` unwrapping is checked before the scalar branch so `(str, Enum)` / `(int, Enum)` mixins (e.g. `ApplicationSignOnMode`) serialize to their `.value`.
- Added `@json_response` decorator, applied innermost on every `@mcp.tool` so every response passes through the canonical serializer exactly once. Note: the decorator catches *any* exception raised while running the wrapped tool, not only a serialization failure — see the module and decorator docstrings in `serialization.py` for the resulting `isError=False` tradeoff.
- Added `okta_mcp_server.utils.serialization.none_body_error()`, a shared helper for the `(None, response, None)` guard above — builds the `{"error": "..."}` envelope and logs a warning in one call instead of repeating the same six lines at every call site.
- Added a structured failure envelope (`{"ok": false, "error": {...}, "status_code": null, "raw": {}}`) returned when serialization itself raises, so callers always receive valid JSON. The full traceback is written to the server log via `logger.exception`; the last 4096 chars can additionally be surfaced to the caller as `raw.traceback_tail` by setting `OKTA_MCP_INCLUDE_RAW=1` (accepted truthy values: `1`, `true`, `yes`, `on`). Default is off to avoid leaking server-side stack frames to MCP clients.
- Centralized JSON normalization in `create_paginated_response()` — the paginated payload is returned untouched and flattened once by the outer `@json_response` decorator, removing the redundant lazy import back into `serialization.py`.
- Removed redundant per-tool `_serialize_*` helpers in `brands.py`, `custom_domains.py`, `email_domains.py`, and `themes.py`. `custom_templates.py` intentionally retains its local `_serialize()` helper because the SDK's `to_dict()` drops server-readOnly preview fields (e.g. `EmailPreview.body`, `.subject`) that `model_dump()` preserves. `custom_pages.py` retains its helper to preserve the legacy `{}` return for legitimate empty-body responses on preview endpoints; the helper now uses `mode="json"` so nested `datetime` / `UUID` / `Enum` fields still meet the RFC 3339 guarantee.
- Reworked `create_device_assurance_policy` and `replace_device_assurance_policy` so `policy_data` is typed as `Dict[str, Any]` at the FastMCP boundary and any `PolicyDataInput` validation error is surfaced as `{"error": "..."}` instead of leaking a plain-text `pydantic.ValidationError`.
- Added `tests/test_serialization.py` (44 tests), `tests/test_custom_domains.py` (7 tests), `tests/test_none_body_guards.py` (28 tests, covering all None-body guards across 9 modules), and `tests/test_scope_stubs.py` (4 tests). Extended `tests/test_device_assurance.py` (136 tests total) and `tests/test_custom_templates.py` (51 tests total).

## v1.1.3

### Bug Fixes
- Upgraded Okta SDK from **3.4.1 → 3.4.4** to fix an upstream deserialization error on `GET /api/v1/policies/{policyId}/rules`. The 3.4.1 SDK modeled the `AccessPolicyConstraint.methods` / `AccessPolicyConstraint.types` enums as uppercase-only (`PASSWORD`, `PUSH`, `SECURITY_KEY`, …), while the live API returns lowercase values (`password`, `push`, `security_key`, …), causing the `list_policy_rules` MCP tool to fail on Access Policy rules that carry authenticator constraints.

## v1.1.2

### Features
- PyPI Release changes

## v1.1.1

### Features
- GA Release changes

## v1.1.0

### Features
- Added Device Assurance Policy tools (`list_device_assurance_policies`, `get_device_assurance_policy`, `create_device_assurance_policy`, `replace_device_assurance_policy`, `delete_device_assurance_policy`) with support for Android, iOS, macOS, Windows, and ChromeOS platforms.
- Upgraded Okta SDK dependency to v3.4.1.
- Added customization tools for brands, custom domains, custom pages, custom templates, email domains, and themes.
- Added scope-based tool loading — tools are now dynamically enabled based on the OAuth scopes available to the configured API token.
- Added `login_failures` system log tool for querying recent authentication failures.

### Bug Fixes
- Fixed pagination bug introduced by Okta SDK v3 upgrade.
- Fixed `add_user_to_group` to be idempotent (no longer errors if user is already a member).
- Fixed `get_logs` to support filtering by `DENY` outcome.
- Added `fetch_all` support to `list_applications`.

### Improvements
- Pagination improvements with better handling of large result sets.

## v1.0.0

- Initial release of the self hosted okta-mcp-server.
