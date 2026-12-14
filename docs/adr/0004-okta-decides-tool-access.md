# ADR 0004: Okta decides per-person tool access; the server keeps a no-write floor

- **Status:** Proposed. It becomes Accepted when the preview-org spike passes
  (`docs/okta-tenant-setup.md`, "Spike: per-person access"). If the spike fails, it is
  Rejected and the fallback below applies.
- **Date:** 2026-12-13
- **Would supersede:** the exposure part of ADR 0001 Decision 4 ("tools are pruned against
  an allowlist" as the server's own decision). The floor parts of Decision 4 stay in force.
- **Design:** `docs/superpowers/specs/2026-12-13-okta-decides-per-person-scopes-design.md`

## Context

Under ADR 0001 the server decides which read tools exist, from `TOOL_SCOPE_REGISTRY` and
the `OKTA_SCOPES` ConfigMap value. Every caller with a valid token gets the same tools.
Two problems follow:

- Access can't be changed from the Okta Admin Console. A change means editing config and
  redeploying, while the organization pays for Okta for AI Agents precisely to govern
  agent access in Okta.
- There is no per-person least privilege among the three admins.

Options considered (see the design doc):

1. **Scopes per person in `scp`**, via access-policy rules. Okta's authorization-server
   rules are evaluated first-match and do not combine, so someone in two role groups
   would get only the first rule's scopes, unless there is one rule per combination.
2. **A `groups` claim**, filtered to groups named after read areas. Group membership is
   managed in the console, and a person's access is naturally the union of their groups.
3. **The service app's grants read from Okta at startup.** Not per-person, needs a
   restart, and needs `okta.apps.read`.
4. **Agent Gateway tool selection only.** Gateway-wide, one lock, in a beta product.

### Cross App Access (XAA) and ID-JAG

XAA and ID-JAG were assessed against Okta's documentation:

- Agent Gateway reaches remote MCP servers through **brokered-consent STS token
  exchange** (`STS_ACCESS_TOKEN`), not ID-JAG. ID-JAG is used by the separate
  `IDENTITY_ASSERTION_MCP_SERVER` connection, where an agent connects to the server
  directly.
- Okta validates an ID-JAG only at a **custom** authorization server. The Okta Management
  API, this server's only downstream, is protected by the **org** authorization server.
  So outbound XAA (T1 → ID-JAG → T3) cannot obtain per-user Management API tokens.
- Claude Code's documentation describes OAuth sign-in for MCP servers (authorization
  code with PKCE), not the ID-JAG client flow.

## Decision

1. **Okta is the policy decision point; the server is the enforcement point.** For each
   caller, the server exposes and runs only:
   `floor ∩ service-app grant (OKTA_SCOPES) ∩ caller's areas`.
2. **The caller's areas come from an access-token claim, `okta_mcp_groups`** (option 2).
   It is a Groups claim on this server's custom authorization server, filtered to names
   starting `okta-mcp.`. Only exact names `okta-mcp.<area>.read` for an area in the
   registry count. Every other value is ignored, including `.manage`-looking names.
   - The claim name is a code constant, not a setting.
   - A missing claim, a missing token, or a malformed claim means **no areas**.
3. **Enforcement in two places.**
   - `tools/list` is filtered per caller. This is best effort, because a gateway may
     cache the list.
   - Each call is checked in `@require_scopes` before the tool body runs, and refused
     with audit `reason="caller_access"`. The call-time check is the security boundary.
4. **The no-write floor is fixed in code** and cannot be changed by configuration or by
   Okta. It covers:
   - refusing any non-`.read` `okta.*` scope in `OKTA_SCOPES` at startup;
   - pruning to `.read` registry tools minus tools with host side effects;
   - re-checking the **unfiltered** tool list at startup;
   - refusing non-`.read` tools at call time.

   Removing the floor needs a superseding ADR.
5. **Agent Gateway is the only supported entry path.**
6. **XAA / ID-JAG is not built.** Revisit when any of these happens:
   1. agents are allowed to connect directly (the XAA MCP-server connection);
   2. this server needs to call a resource protected by a custom authorization server
      on a user's behalf (outbound XAA is then the right pattern);
   3. Okta accepts ID-JAG for its own management APIs.

   The audit log already records a token's `act` chain when one is present.

## Consequences

- **Group membership becomes authorization.** Anyone who can create, rename or change
  membership of an `okta-mcp.*` group can grant access to directory data. The runbook
  must restrict that to super admins or a dedicated role, keep these groups out of
  delegated group-admin resource sets, and alert on changes in the System Log.
- Revoking access takes effect on the caller's next access token, within the token
  lifetime (5 minutes).
- All calls still use the one service app. Per-person control covers **which tools**,
  not **which records**.
- `OKTA_MCP_AUTH_REQUIRED_SCOPES` (`okta-mcp.read`) stays as the scope that lets a caller
  connect. A token with no area groups sees only `get_scope_status`.
- **If the spike shows the gateway's downstream token has no per-user groups claim,**
  this ADR is Rejected. The fallback is gateway-wide tool selection (option 4) on top of
  ADR 0001's allowlist.
