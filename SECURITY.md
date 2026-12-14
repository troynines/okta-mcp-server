# Security Policy

## Report a Vulnerability
At Okta we take the protection of our customers’ data very seriously. If you need to report a vulnerability, please visit https://www.okta.com/vulnerability-reporting-policy/ for more information.

## Threat Model (fork: remote read-only mode)

Scope: the Streamable HTTP, read-only deployment behind Okta Agent Gateway described in
[ADR 0001](docs/adr/0001-remote-read-only-transport.md), [ADR 0002](docs/adr/0002-disable-stdio-transport.md) and
[SPEC.md](SPEC.md). The stdio transport is disabled; its code is unreachable but still ships in the image.

### Assets
- The API Services app **private key**, and the Management API access token derived from it.
- Okta **directory data** returned by tools (user PII, group membership, System Log entries).
- **Integrity** of the production Okta org.

### Trust boundaries
1. Okta Agent Gateway (Okta cloud) → this server (public HTTPS ingress). Untrusted network; authenticated by JWT.
2. This server → Okta Management API. Authenticated with private_key_jwt as the service app.
3. Okta data → the calling LLM. **Untrusted content**: any profile field can carry prompt-injection text.

### Threats and mitigations (STRIDE)

| Threat | Mitigation | Status |
| --- | --- | --- |
| **S**poofed caller hits `/mcp` directly | RS256 JWT is required, with `iss`/`aud`/`exp`/`nbf`/`scp` checked; optional `cid` allowlist; `alg` pinned (no `none`/HS256 confusion) | Implemented |
| **S**poofed `Host` / DNS rebinding | Only the public host is allowed; browser `Origin`s are rejected | Implemented |
| **T**ampering with the org through an injected instruction | Read-only: no `.manage` scope at startup, an allowlist of read tools, a public `list_tools()` re-check, and a call-time refusal in `@require_scopes` | Implemented |
| **T**ampering through local side effects (file writes) | `export_users_csv` (caller-chosen file path) is excluded from read-only mode | Implemented |
| **E**levation through the disabled stdio path (device flow, write tools, auto-confirm) | `main()` refuses non-remote transports; the lifespan refuses unless the remote context exists, which also blocks `mcp run`/`mcp dev`; no `PlaintextKeyring` in the image | Implemented |
| **R**epudiation: who read which user? | Per-call `audit` log line with token `sub`/`cid`/`uid`, tool and outcome | Implemented; whether `sub` is the human must be confirmed in the tenant |
| **I**nformation disclosure: the key leaks | Key read from a file only (env var refused); never logged; Key Vault CSI mount (part 3) | Implemented (code) |
| **I**nformation disclosure: tokens or PII in logs | Tokens never logged; audit logs argument *names* only; tracebacks are not returned to clients unless `OKTA_MCP_INCLUDE_RAW` is set | Partial: about 27 existing DEBUG lines still log filters and profile values |
| **I**nformation disclosure: an LLM exfiltrates PII through other tools | Out of the server's reach: run the MCP client with no outbound/web tools; NetworkPolicy egress limited to the Okta org (part 3) | Planned |
| **D**enial of service | `fetch_all` capped at 500 pages; Okta rate limits; auth-call timeouts | Partial: no per-caller rate limit yet |
| **E**levation via a forgotten tool registration | The registry-completeness test fails CI; read-only mode is an allowlist, so unregistered tools are removed | Implemented |
| **E**levation via an MCP SDK change to the private `_tool_manager` | `verify_read_only` checks the public API and aborts startup | Implemented |

### Known open issues
- Upstream issues in now-unreachable stdio code (unreachable here, but report them privately through the policy above): `export_users_csv` writes to an **LLM-chosen path** and creates any missing directories; destructive tools for users, policies and device assurance (and `deactivate_application`) **auto-confirm** when the client lacks MCP elicitation.
- The image still ships the dormant stdio code and the `keyring`/`keyrings.alt` packages (ADR 0002 option 2 would remove them).
- Agent Gateway (beta) does not document the downstream token's claims; `sub`/`cid` semantics must be verified in the tenant.
