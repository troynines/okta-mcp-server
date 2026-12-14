# ADR 0003: Data-egress limits, DPoP and deployment hardening

- **Status:** Accepted
- **Date:** 2026-12-13
- **Relates to:** ADR 0001 (remote read-only mode), ADR 0002 (stdio disabled). Supersedes nothing.

## Context

ADRs 0001 and 0002 made the server read-only and remote-only, so it can no
longer change the production org. The remaining risk is **reading too much**:

- An LLM is steered by whatever text it reads, and Okta profile fields are
  attacker-influenced. A prompt-injected agent can ask for `fetch_all=true`.
  Upstream allows up to 500 pages per call (about 100,000 users at 200 per page).
  That is a full directory export in one tool call.
- About 27 upstream `logger.debug(...)` lines log search filters and profile
  values. With `OKTA_LOG_LEVEL=DEBUG` those values would land in the cluster's
  log pipeline. That defeats the audit log's names-only design (SPEC §7.2) and
  copies PII into a second store with its own retention and readers.
- `OKTA_LOG_FILE` writes logs inside the container. That keeps records in the
  pod, outside the log pipeline, and it is incompatible with a read-only root
  filesystem.
- The container and Kubernetes configuration is the other half of the security
  boundary (non-root, read-only filesystem, key as a file, default-deny network),
  but nothing tested it, so one careless edit could undo it unnoticed.

The deployment target is AKS, with the key in Azure Key Vault, serving three
Okta admins through Okta Agent Gateway.

## Decision

1. **Deployment-wide page cap.** `OKTA_MCP_MAX_PAGES` (1–500, default **10**)
   bounds every `fetch_all` call. It is enforced centrally in
   `paginate_all_results` as `min(caller_max, cap)`, so no tool and no tool
   argument can raise it. Truncated results already say why they stopped
   (`stop_reason`), so the agent can narrow its query instead of failing silently.
2. **No PII-bearing log levels.** Remote mode refuses `OKTA_LOG_LEVEL` values of
   `DEBUG` and `TRACE` at startup. It also pins the MCP SDK / uvicorn log level, so
   `FASTMCP_LOG_LEVEL` cannot re-enable protocol debug logging.
3. **Logs go to stdout only.** Remote mode refuses `OKTA_LOG_FILE`.
4. **When a client id is refused, log it.** The `cid` of a token that is validly
   signed but not on the allowlist is logged. It has already been verified by
   Okta's signature, it is not secret, and the operator needs it to set
   `OKTA_MCP_AUTH_ALLOWED_CLIENT_IDS` the first time.
5. **Deployment hardening is specified and tested** (SPEC §10), and covers:
   - a multi-stage image with a fixed non-root UID, digest-pinned bases, and
     `uv sync --frozen --no-dev`;
   - Pod Security "restricted" enforced on the namespace;
   - the key mounted read-only from Key Vault via the Secrets Store CSI driver
     with Workload Identity, and never synced to a Kubernetes Secret;
   - default-deny NetworkPolicy;
   - an Ingress that exposes only `/mcp` and its protected-resource metadata.

   `tests/remote/test_deployment_hardening.py` parses these files in CI, and CI
   scans the built image for fixable HIGH/CRITICAL CVEs and secrets.
6. **DPoP-bound service tokens** (SPEC §5.5). The Okta SDK runs with
   `dpopEnabled: True`, so each Management API access token is bound to an RSA
   key the SDK generates in memory and rotates every 24 hours. A token copied
   out of the process (from a log line or a heap dump) cannot be replayed
   without that key. The service app must have Okta's "Require DPoP header in
   token requests" setting enabled; the runbook says to enable or confirm it,
   and the preview-org checklist proves the org accepts the server's tokens.

## Consequences

- A legitimate "list every user" question now returns the first ~2,000 records
  with a truncation reason. Operators who need more raise `OKTA_MCP_MAX_PAGES`
  deliberately, and can see that they did in the ConfigMap's history.
- If DPoP fails (for example the org rejects the proof), startup succeeds but
  every tool call returns an Okta auth error. The SDK's DPoP error messages name
  the cause. There is no opt-out flag; turning DPoP off needs a superseding ADR.
- Debug logging can no longer be used to troubleshoot in production. Reproduce
  against a non-production org instead.
- Standard NetworkPolicy cannot filter by hostname. Egress is limited to HTTPS
  on public addresses (private ranges and IMDS are excluded). Restricting it to
  the Okta org needs Cilium FQDN policy or Azure Firewall (a P1 follow-up).
- The manifests contain `REPLACE_` placeholders for tenant and cluster values,
  and `deploy/k8s/check-placeholders.sh` refuses to continue while any remain.
- The image applies Debian security updates at build time, on top of the pinned
  base digest. Because of that, an image rebuilt later is not byte-identical to
  an earlier build. The weekly CI rescan catches new CVEs.
