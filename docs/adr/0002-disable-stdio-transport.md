# ADR 0002: Disable the stdio transport (remote-only)

- **Status:** Accepted
- **Date:** 2026-12-13
- **Supersedes:** ADR 0001, Decision 1 ("Opt-in transport … the default stays `stdio`")

## Context

ADR 0001 added a remote, read-only Streamable HTTP mode and kept stdio as the
default for upstream compatibility. This fork's only deployment is the shared
remote server behind Okta Agent Gateway, used by three Okta admins against the
production org. A stdio path that still works widens what can run with this
codebase's credentials:

- The device flow and keyring code paths. In a container, `keyrings.alt`'s
  `PlaintextKeyring` writes tokens to disk.
- Write tools, MCP-elicitation fallbacks that auto-confirm destructive
  operations, and `export_users_csv` (an LLM-chosen file path). All of these are
  reachable over stdio.
- The `mcp[cli]` dependency's `mcp run` / `mcp dev` commands, which can import
  `server.py` and start stdio **without going through `main()`**.

We considered two ways to turn stdio off:

1. **Disable.** Refuse to start on any transport other than `streamable-http`,
   and leave the stdio-only code in place but unreachable.
2. **Remove.** Delete the stdio, device-flow, keyring, stub and elicitation-fallback
   code and the `keyring`/`keyrings.alt` dependencies.

## Decision

Option 1, **disable**:

1. `OKTA_MCP_TRANSPORT` MUST be `streamable-http`. If it is unset or `stdio`, the
   server refuses to start, with exit code 1.
2. There are two guards, because there are two ways in:
   - `main()` (the `okta-mcp-server` console script) refuses before serving.
   - The lifespan, which every transport enters (including `mcp run` / `mcp dev`),
     refuses unless `main()` already built the remote context. It never falls back
     to the device flow or keyring.
3. The stdio-only code stays in the tree, unreachable, so the fork can keep
   merging upstream fixes and contributing back.
4. The container image no longer selects `PlaintextKeyring`.

## Consequences

- Smaller runtime attack surface with a small diff from upstream. The image still
  *ships* the unreachable code and the `keyring`/`keyrings.alt` packages; removing
  them would need a superseding ADR (option 2).
- Local development can no longer use Claude Desktop/Code launching the server as
  a subprocess. Developers run the HTTP server with a token from a non-production
  Okta authorization server.
- The upstream unit tests for write tools and the device flow still run against
  the dormant code, which keeps upstream merges safe. Tests for the old stdio
  lifespan are replaced by tests that it refuses to run.
- `OKTA_MCP_READ_ONLY` can only ever be true (remote mode already requires it).
