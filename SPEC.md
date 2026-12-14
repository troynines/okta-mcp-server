# SPEC: Okta MCP Server (fork), remote read-only mode

Normative requirements for this fork's additions. Keywords follow RFC 2119/8174 (uppercase only).
Rationale lives in [docs/adr/0001-remote-read-only-transport.md](docs/adr/0001-remote-read-only-transport.md)
(§1–§8; section numbers match that ADR's Decision list), ADR 0002 (§1) and
[ADR 0003](docs/adr/0003-egress-limits-and-deployment-hardening.md) (§5.5, §9–§10). Behaviour inherited unchanged from upstream
(stdio mode, tool semantics) is out of scope for this document.

## §1 Transport (remote-only, ADR 0002)
- 1.1 `OKTA_MCP_TRANSPORT` MUST be `streamable-http`. If it is unset or `stdio`, the server MUST exit with code 1 before serving.
- 1.2 Any value other than `stdio` or `streamable-http` MUST be a configuration error.
- 1.3 The lifespan MUST refuse to serve (raise) unless `main()` built the remote context. This covers entry points that bypass `main()`, such as `mcp run` / `mcp dev`. It MUST NOT fall back to the device flow or the OS keyring.
- 1.4 Stdio-only code MAY remain in the tree, unreachable, for upstream compatibility.
- Tests: `tests/test_server_lifespan.py`, `tests/remote/test_runtime_config.py::TestTransportParsing`.

## §2 Configuration fails closed
- 2.1 In remote mode, bind host, port, public URL, issuer, audience and required scopes MUST be set explicitly; the server MUST NOT invent defaults for them.
- 2.2 URLs (public, issuer, JWKS, org) MUST be `https://` with no credentials, query or fragment; the org URL MUST have no path.
- 2.3 An unrecognised boolean value MUST be an error, never "false".
- 2.4 Invalid configuration MUST stop the process before it listens.
- Tests: `test_runtime_config.py::TestRemoteMode`, `test_service_auth.py::TestValidateOrgUrl`.

## §3 Inbound authentication
- 3.1 Every MCP request in remote mode MUST carry a Bearer JWT; otherwise the server MUST respond `401` with RFC 9728 `resource_metadata`.
- 3.2 The token MUST be RS256-signed by a key from the configured JWKS; `alg` values other than RS256 MUST be rejected.
- 3.3 `iss` and `aud` MUST equal the configured values; `exp`, `iat`, `iss`, `aud`, `sub` MUST be present; `exp`/`nbf` MUST be enforced (≤ 30 s leeway).
- 3.4 Every configured required scope MUST be present in `scp` (or RFC 9068 `scope`).
- 3.5 When a client-id allowlist is configured, `cid` MUST be in it.
- 3.6 Tokens MUST NOT be logged.
- Tests: `test_token_verifier.py`, `test_http_transport.py::test_no_token_is_401_with_resource_metadata`, `::test_invalid_token_is_401`.

## §4 Read-only
- 4.1 Remote mode MUST be read-only; `OKTA_MCP_READ_ONLY=false` MUST be refused.
- 4.2 A read-only server MUST refuse to start if `OKTA_SCOPES` contains any `okta.*` scope not ending in `.read`.
- 4.3 Tool exposure MUST be an allowlist: registry tools with a `.read` scope and `get_scope_status`, minus tools with local side effects. (`.read` scope stubs are allowlisted but never registered remotely, see 4.6.) All other tools MUST be removed, including unregistered ones.
- 4.4 After pruning, the server MUST verify the public `list_tools()` result against the allowlist and MUST abort startup on any mismatch.
- 4.5 At call time, a tool requiring a non-`.read` scope MUST be refused without running its body.
- 4.6 Read-only servers MUST NOT advertise write scopes (no `.manage` stubs, no "add a scope" advice for writes). Remote mode MUST NOT register scope stubs at all, because remote callers cannot change the server's scopes.
- 4.7 Every registered tool MUST appear in `TOOL_SCOPE_REGISTRY` (CI-enforced).
- Tests: `test_read_only.py`, `test_registry_completeness.py`, `test_runtime_config.py::TestRemoteMode::test_read_only_false_refused`.

## §5 Service credential
- 5.1 Remote mode MUST call Okta with the Okta SDK's `PrivateKey` mode, using a key read from `OKTA_PRIVATE_KEY_FILE`.
- 5.2 `OKTA_PRIVATE_KEY` (key material in an env var) MUST be refused in remote mode.
- 5.3 One SDK client SHOULD be reused per process.
- 5.4 Every HTTP call to Okta (OAuth token requests and Management API calls) MUST have a timeout. The SDK's default of 0 means none, so it is set explicitly.
- 5.5 Management API access tokens MUST be DPoP-bound (RFC 9449), with the proof key held only in process memory.
- Tests: `test_service_auth.py`.

## §6 One-time initialisation
- 6.1 Authentication, pruning and read-only verification MUST run once per process, before the transport starts. The lifespan MUST NOT authenticate at all; it only yields the pre-built context (§1.3).
- Tests: `test_http_transport.py::test_valid_token_calls_tool_and_context_is_built_once`, `tests/test_server_lifespan.py`.

## §7 Audit
- 7.1 Every exposed tool MUST be wrapped by `@require_scopes` or `@audited`, and every call MUST emit exactly one log record with `audit=True`, carrying tool name, outcome (`ok`/`error`/`denied`/`exception`), duration, and caller identity (`sub`, `cid`, `uid` when present).
- 7.2 Audit records MUST include argument names only, never argument values.
- 7.3 An audit failure MUST NOT fail the tool call.
- Tests: `test_audit.py`.

## §8 Transport hardening
- 8.1 DNS-rebinding protection MUST be enabled, with the public URL's host as the only allowed `Host`.
- 8.2 Requests carrying a browser `Origin` MUST be rejected.
- 8.3 `/healthz` MAY be unauthenticated and MUST NOT return org or tool data.
- Tests: `test_http_transport.py::test_foreign_host_header_rejected`, `::test_browser_origin_rejected`.

## §9 Data-egress and logging limits (ADR 0003)
- 9.1 Remote mode MUST refuse `OKTA_LOG_LEVEL` values `DEBUG` and `TRACE`, MUST refuse `OKTA_LOG_FILE`, and MUST pin the MCP SDK's own log level to the validated level.
- 9.2 A `fetch_all` call MUST NOT fetch more pages than `OKTA_MCP_MAX_PAGES` (1–500; default 10 when unset). The cap MUST be enforced centrally (`paginate_all_results`), so neither a tool nor a tool argument can exceed it. A read tool with its own pagination loop (today: `list_catalog_apps`) MUST apply the same cap via `max_fetch_pages()`. Internal duplicate-check loops in write tools (`create_brand`, `create_email_domain`, `create_email_customization`) are out of scope: they return no listed data and are never exposed in read-only mode (§4.3). A value outside 1–500 MUST be a configuration error.
- 9.3 A token refused only by the `cid` allowlist MAY have its verified `cid` logged; the token itself MUST NOT be (§3.6).
- Tests: `test_runtime_config.py::TestEgressAndLoggingLimits`, `test_fetch_cap.py` (incl. `::test_oin_catalog_walk_respects_cap`), `test_token_verifier.py::test_refused_client_id_logged_but_token_never_logged`.

## §10 Deployment hardening (ADR 0003)
- 10.1 The image MUST run as a fixed non-root UID (10001), MUST pin base images by digest, MUST install dependencies with `uv sync --frozen --no-dev`, and MUST NOT configure a plaintext keyring. Secrets MUST be excluded from the build context.
- 10.2 The AKS namespace MUST enforce Pod Security `restricted`. The pod MUST run as non-root with a RuntimeDefault seccomp profile, a read-only root filesystem, no privilege escalation, all capabilities dropped, no Kubernetes API token, no host namespaces or hostPath, and a memory limit.
- 10.3 The service-app private key MUST reach the pod only as a read-only file from Azure Key Vault (Secrets Store CSI, Workload Identity), MUST NOT be synced to a Kubernetes Secret, and MUST NOT appear in any environment variable or ConfigMap. The local compose file MUST likewise mount it as a file and publish on loopback only.
- 10.4 Networking MUST be default-deny. Egress MUST exclude private ranges and the instance metadata endpoint. The Service MUST be cluster-internal, and the Ingress MUST use TLS and expose only `/mcp` and its protected-resource metadata.
- 10.5 CI MUST fail on any fixable HIGH or CRITICAL vulnerability, or any secret, in the built image, and SHOULD rescan weekly.
- Tests: `test_deployment_hardening.py`; 10.5 by `.github/workflows/container-scan.yml`.
