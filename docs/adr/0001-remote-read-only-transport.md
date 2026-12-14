# ADR 0001: Remote, read-only Streamable HTTP mode behind Okta Agent Gateway

- **Status:** Accepted. Decision 1 superseded by [ADR 0002](0002-disable-stdio-transport.md)
- **Date:** 2026-12-13

## Context

The server was stdio-only: each operator ran it locally, authenticated with the
Device Authorization Grant (or Private Key JWT), and cached tokens in the OS keyring.

We want three Okta admins to use one shared deployment against the **production**
Okta org, through **Okta Agent Gateway** (Okta for AI Agents), with Claude Code
registered as an AI agent in Okta. Agent Gateway only calls *remote* MCP servers
over HTTPS from Okta's cloud. It authenticates to them with OAuth 2.0 Bearer tokens
issued by an Okta authorization server, never by forwarding the agent's own token.
The deployment target is a container in Azure Kubernetes Service (AKS).

This crosses a new trust boundary. The server becomes reachable over the network
and holds a Management API credential, and some of its callers are AI agents
whose prompts can contain attacker-controlled Okta data (indirect prompt injection).

Constraints discovered while designing:

- In MCP SDK 1.30, stateless Streamable HTTP calls the low-level `Server.run()`
  **once per request**, and `run()` enters the lifespan. The upstream lifespan
  authenticates and prunes tools, and can call `sys.exit(1)`, so it must not run
  per request.
- `FastMCP` validates `auth` / `token_verifier` in `__init__`, and every tool
  module imports the module-level `mcp`. So transport config must be known
  before `FastMCP(...)` is constructed.
- Okta custom authorization servers issue their own `aud` value rather than the
  RFC 8707 resource URL, so audience is checked in the verifier
  (`validate_token_resource=False`).
- Agent Gateway is labelled **beta** and the Okta Managed MCP Server is **Early
  Access**. The exact claims the gateway's downstream token carries (`sub`,
  `cid`) are not documented, so they are configurable and logged, not assumed.

## Decision

1. **Opt-in transport.** `OKTA_MCP_TRANSPORT=streamable-http` enables remote mode.
   The default stays `stdio`, so upstream behaviour is unchanged.
2. **Fail closed on configuration.** Remote mode refuses to start unless every
   security-relevant value is set explicitly. The server provides no defaults for
   issuer, audience, required scopes, public URL, bind host or port, or key file.
3. **Inbound authentication.** Every MCP request must carry an RS256 JWT from the
   configured Okta authorization server. The server validates the signature (JWKS),
   `iss`, `aud`, `exp`/`iat`/`nbf`, the required `scp` scopes, and optionally a
   `cid` allowlist. It uses the SDK's `TokenVerifier` / `AuthSettings`, not
   custom middleware.
4. **Read-only is mandatory in remote mode.** Startup refuses any `.manage` scope
   in `OKTA_SCOPES`. Tools are pruned against an **allowlist** (`.read` registry
   tools, `.read` scope stubs, `get_scope_status`). Anything else is removed,
   including tools missing from the registry. The public `list_tools()` result is
   then re-checked, so a change in FastMCP's private `_tool_manager` fails startup
   instead of failing open. `@require_scopes` also refuses non-`.read` scopes at
   call time. Stdio mode can opt in with `OKTA_MCP_READ_ONLY=true`.
5. **Service credential.** Remote mode calls the Management API with the Okta
   SDK's own `PrivateKey` authorization mode, using a key **file**
   (`OKTA_PRIVATE_KEY_FILE`, mounted from Azure Key Vault). One cached client is
   used per process. Keyring, device flow and browser launch are not used.
6. **One-time initialisation.** Auth, pruning and the read-only self-check run
   once in `main()` before the transport starts. The lifespan only yields the
   pre-built context.
7. **Audit log.** Every tool call emits one structured `audit` log line with tool
   name, outcome, duration, token `sub`/`cid`/`uid`, and **argument names only**
   (no values, which may contain PII).
8. **Transport hardening.** DNS-rebinding protection is on, with the public host as
   the only allowed `Host`. No browser `Origin` is allowed. `/healthz` is
   unauthenticated and returns no data.

## Consequences

- Okta's System Log attributes every Management API call to the **service app**,
  not to the human. The server's audit log is the only per-person record, and only
  if the gateway's token carries the user in `sub` (to be verified in the tenant).
- Write tools are unavailable remotely until a superseding ADR designs write
  controls (confirmation over stateless transport, a per-tool allowlist, and
  approval).
- Device-flow and keyring code paths remain for stdio users.
- The server depends on beta/EA Okta features. A gateway contract change may
  require new verifier configuration.
- Open items: confirm the downstream token's `sub`/`cid` in the tenant; confirm
  Okta's published egress IPs for an ingress allowlist (part 3).
