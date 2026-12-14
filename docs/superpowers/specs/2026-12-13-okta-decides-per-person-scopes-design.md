# Design: Okta decides tool access, per person; the server keeps a no-write floor

- **Date:** 2026-12-13
- **Status:** Approved by the owner on 2026-12-13. Code is gated on the preview-org spike.
- **Leads to:** [ADR 0004](../../adr/0004-okta-decides-tool-access.md) (Proposed until the spike passes), then SPEC §3 and §4 changes

> **Revision (owner decisions, 2026-12-13).** These supersede the earlier draft text below where they differ:
> 1. **The `groups` claim is the mechanism, not per-rule `scp`.** Okta's authorization-server rules are first-match and don't combine, and an admin may hold several areas. The claim is `okta_mcp_groups` (a code constant), a Groups claim filtered to names starting `okta-mcp.`. Group names equal area names (`okta-mcp.logs.read`), and a person's areas are the union of their groups. There is no claim-source setting and no `scp` per-area path.
> 2. **Agent Gateway is the only entry path.** The gateway reaches this server with brokered-consent STS, getting a token from *our* custom authorization server for the person (one-time consent).
> 3. **XAA / ID-JAG is assessed and not built.** See ADR 0004 for the reasons and revisit triggers.
> 4. **The call-time check is the security boundary.** Filtering `tools/list` is best effort, because a gateway may cache the list. That is accepted, and the spike records the behaviour.
> 5. **Group management is part of the threat model.** The runbook restricts who can create, rename or change membership of `okta-mcp.*` groups (super admin or a dedicated role), keeps them out of delegated group-admin resource sets, and alerts on changes.
> 6. **The startup check runs against the unfiltered tool list**, so a token-less filtered list can't weaken SPEC §4.4. A missing token at call time means deny. Tests use a token fixture, never a test-mode bypass.
> 7. **If the spike shows no per-user claim reaches the server,** ADR 0004 is Rejected and the fallback is gateway-wide tool selection on top of ADR 0001's allowlist. No code lands before the spike passes.

## Intent and why

Which read tools the agent can use, and **who** can use each one, should be decided
and changed in the **Okta Admin Console** (Okta for AI Agents / Agent Gateway and the
custom authorization server), not in the server's code. Today:

- The server decides with a hard-coded allowlist (`scope_guard.read_only_allowlist`),
  derived from `TOOL_SCOPE_REGISTRY` and the `OKTA_SCOPES` ConfigMap value. Changing
  it needs a redeploy.
- All three admins get the same tools: the inbound token carries a single scope,
  `okta-mcp.read`.

The owner chose to have **Okta decide, with the server keeping a no-write floor**, using
**per-person scopes in the caller's token**.

## Goals
- G1. In the console, an admin can grant or revoke a person's access to a read area
  (users, groups, logs, …). The change takes effect on that person's next token
  (≤ 5 min), with no redeploy.
- G2. A caller sees, in `tools/list`, only the tools their token allows, and cannot
  call any other tool.
- G3. The **no-write floor** holds whatever Okta grants: no write scopes, no write
  tools, and no tools with host side effects (`export_users_csv`). A console mistake
  cannot unlock writes.
- G4. Every decision fails closed. A missing claim, an unknown scope or a missing
  token means **deny**.
- G5. Audit lines show which tools were denied for lack of a per-person scope.

## Non-goals
- Per-record data scoping (which users or groups a person may see). Every call still
  uses the same service app, so the Okta data the server can reach is the same for
  everyone. Doing that would need per-user tokens (token exchange) and is future work.
- Writes. Out of scope. Lifting the floor needs its own superseding ADR.
- Changing the outbound credential (service app, DPoP, `OKTA_SCOPES`) beyond what
  the floor already requires.

## Anti-goals (a failure even if it works)
- **A role table inside the server** (person → tools). That moves control back into
  code and config, which is the opposite of the intent.
- **Failing open:** showing or running a tool when the token's scopes can't be read.
- **A floor that is configurable** by an environment variable or by Okta.

## Constraints
- MCP Python SDK 1.30.0, stateless Streamable HTTP. `get_access_token()` returns the
  verified token for the current request (a contextvar set by the SDK's auth middleware).
- `TOOL_SCOPE_REGISTRY` stays the single source of truth for tool → Okta scope.
- Agent Gateway is **beta**, and what it puts in downstream tokens is undocumented (see Risks).
- Spec governance: ADR 0001 is Accepted and immutable, so ADR 0004 supersedes the
  relevant part. SPEC §4 MUSTs change in the same PR, and each new MUST gets a test.
- Not yet deployed anywhere, so no migration or backward compatibility is needed.

## Approaches considered
1. **Per-person scopes in the caller's token (chosen).** One inbound scope per read
   area. Access-policy rules in the custom authorization server decide who gets which.
   The server filters `tools/list` and checks each call against the caller's token.
   Per-person, takes effect without a redeploy, most code.
2. Server reads the service app's grants from Okta at startup. Not per-person, needs
   a restart, and needs `okta.apps.read`, which over-grants.
3. Gateway tool selection only. Almost no code, but a single lock in a beta console
   and not per-person.

The owner picked 1. Agent Gateway's tool selection can still be layered on top as a
coarse, gateway-wide filter.

## Decided design

### Scope families (derived, not configured)
Each registry scope `okta.<area>.read` maps mechanically to the inbound scope
`okta-mcp.<area>.read`, keeping the area's exact casing (`okta-mcp.deviceAssurance.read`).
That gives 10 families today: users, groups, apps, logs, policies, deviceAssurance,
brands, templates, domains, emailDomains. Because the mapping is a pure function of
the registry, adding a tool needs no new table. A completeness test fails if any
exposed tool's family cannot be derived.

- `okta-mcp.read` stays the **connect scope** (`OKTA_MCP_AUTH_REQUIRED_SCOPES`): without
  it the request gets `401`. With it but no family scopes, the caller sees no tools
  except `get_scope_status`.
- The prefix `okta-mcp` is a code constant, not a setting.

### Effective tools for a caller
```
exposed(caller) = FLOOR  ∩  service-app grant  ∩  caller's family scopes
FLOOR           = registry tools with an okta.*.read scope, minus LOCAL_SIDE_EFFECT_TOOLS
service grant   = tools whose okta.*.read scope is in OKTA_SCOPES (existing startup pruning)
caller          = tools whose okta-mcp.<area>.read scope is in the verified token's scp
```
`get_scope_status` is always listed, and it reports the caller's effective tools.

### Enforcement points
1. **Startup (unchanged floor):** refuse any non-`.read` `okta.*` scope in
   `OKTA_SCOPES`, prune to FLOOR ∩ service grant, and verify through `list_tools()`.
2. **`tools/list` per caller:** a `FastMCP` subclass overrides `list_tools()` and
   filters by `get_access_token()`. If there is no token, it returns only
   `get_scope_status`.
3. **Each call:** `@require_scopes` adds a caller check. A call without the tool's
   family scope is refused **before the tool body runs** (the SDK is never called),
   audited as `denied` with `reason="caller_scope"`.
4. The floor's call-time refusal of non-`.read` tools stays as it is.
5. If a token carries a **write-looking scope** (e.g. `okta-mcp.users.manage`), the
   server ignores it. No family maps to it, so it grants nothing (G3).

### Okta side (runbook changes)
- Custom authorization server: add the 10 family scopes. Access-policy rules: one per
  role group, granting the connect scope plus that role's families.
- The Agent Gateway resource requests the connect scope plus all family scopes. Okta
  issues each person only what their rule allows (**to be verified, see Risks**).
- Proposed default role groups (the owner may refine them):
  | Group | Families |
  | --- | --- |
  | `okta-mcp-directory` | users, groups, apps |
  | `okta-mcp-security` | logs, policies, deviceAssurance |
  | `okta-mcp-branding` | brands, templates, domains, emailDomains |
  Each admin is placed in one or more groups.

## Risks
- **R1 (feasibility, highest).** Agent Gateway may not request per-user scopes, or
  Okta's rule matching may refuse the whole request instead of issuing a subset.
  **Mitigation:** the first task is a preview-org spike. Two test users with
  different rules call through the gateway, and we read the `scp` each gets.
  **Fallback** (same server design, different claim): a `groups` claim on the custom
  authorization server, filtered to groups named exactly after families
  (`okta-mcp.logs.read`, …). Group membership in the console grants the family. The
  server reads families from `scp` **or** that `groups` claim, but only one claim
  source is configured, never both. Which source is used becomes one setting decided
  after the spike.
- R2. FastMCP may later change how `list_tools` is registered. A test drives the real
  SDK over HTTP with two different tokens, so that change would fail CI.
- R3. Removing a person's access takes up to the token lifetime (5 min) to take effect.
  This is accepted, and documented in the runbook.

## Testing
- Unit: family derivation (all 10, camelCase), completeness against the registry,
  and effective-tool computation.
- Call-time: a family scope is missing → `denied`, and the SDK mock is **not called**.
  A write-looking token scope grants nothing.
- HTTP (in-process, real SDK middleware): two tokens with different families get
  different `tools/list` results. Calling a tool outside a token's families is refused.
- Floor: `OKTA_SCOPES` with `.manage` still refuses startup. `export_users_csv` is never
  listed, whatever the token says.
- Every behavioural test cites its SPEC section.

## Docs
ADR 0004; SPEC §3 (family scopes) and §4 (floor, plus per-caller exposure); README
(scope tables, env notes); runbook steps 2–3 and step 5 (spike); SECURITY (threat rows:
per-person least privilege, R1); CHANGELOG; CLAUDE.md.

## Left to the builder
- Exact module layout (e.g. `utils/caller_scopes.py`) and the subclass name.
- The exact denial message text, as long as it names the missing family scope and
  says that access is granted in Okta.
- Whether `get_scope_status` also lists the caller's denied tools.
