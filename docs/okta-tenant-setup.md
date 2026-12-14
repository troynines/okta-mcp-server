# Okta tenant setup (runbook)

This is the Okta side of the deployment in [ADR 0001](adr/0001-remote-read-only-transport.md):
three Okta admins use Claude Code, registered as an AI agent, through **Okta Agent
Gateway**. The gateway calls this read-only MCP server on AKS
([deploy/k8s](../deploy/k8s/README.md)), and the server calls the Okta Management API.

```
 admin (phishing-resistant MFA)
   └─ Claude Code (AI agent, OIDC + PKCE)
        └─ Okta Agent Gateway ──(JWT from custom AS: aud=api://okta-mcp, scp=okta-mcp.read)──▶ MCP server (AKS)
                                                                                              └─(DPoP-bound token, okta.*.read, Read-Only Admin role)──▶ Okta Management API
```

There are two separate credentials, on purpose:

| | Inbound (gateway → server) | Outbound (server → Okta API) |
| --- | --- | --- |
| Issued by | A **custom authorization server** you create (step 2) | The **org authorization server** |
| Proves | "This call came through the gateway, for one of the three admins" | "This is the MCP server's service app" |
| Can do | Nothing in Okta by itself; it only opens `/mcp` | Read the directory, limited by scopes **and** the admin role |

> [!WARNING]
> Agent Gateway is **beta** and the Okta for AI Agents features may change. Do steps
> 1–5 in a **preview/non-production org first**, and finish the checklist in step 5
> before you repeat them in production.

---

## Step 1: Service app (outbound credential)

The server calls Okta as this app. Least privilege is enforced twice: by the OAuth
scopes granted, and by the admin role assigned. Okta requires both.

1. **Generate the key pair yourself**, so Okta never holds the private key and no
   one has to copy it out of a browser. Run this from the repo, in an empty
   temporary directory:

   ```bash
   umask 077
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out okta-mcp-key.pem
   # Public key as a JWK, to paste into Okta (uses PyJWT, already a dependency):
   # It prints only the public fields (kty, n, e), never the private exponent.
   uv run --project /path/to/okta-mcp-server python -c \
     "import sys,json,jwt; from cryptography.hazmat.primitives.serialization import load_pem_private_key as l; \
      k=jwt.algorithms.RSAAlgorithm.to_jwk(l(open(sys.argv[1],'rb').read(),None).public_key(),as_dict=True); \
      print(json.dumps({'kty':k['kty'],'e':k['e'],'n':k['n'],'use':'sig'}))" okta-mcp-key.pem
   ```

2. **Create the app:** *Applications* (newer consoles: *Applications and Resources → Applications*)
   → *Create App Integration* → **API Services**.
   Name it `okta-mcp-server (read-only)`.
3. **Client authentication:** *Public key / Private key*. Add the JWK from step 1.
   Note the **Client ID** (`OKTA_CLIENT_ID`) and the key's **KID** (`OKTA_KEY_ID`).
4. **DPoP:** **enable** (or confirm it is enabled) **"Require Demonstrating Proof of
   Possession (DPoP) header in token requests"**. The server always sends DPoP proofs
   (SPEC §5.5), so the app and the server must agree. A stolen token is then useless
   without the server's in-memory key.
5. **Okta API Scopes:** grant **only** the `okta.*.read` scopes for the tools you
   want (see the README "Scope → Tool mapping"). Grant no `.manage` scope: the
   server refuses to start if `OKTA_SCOPES` contains one. Put the same list in
   `OKTA_SCOPES`.
6. **Admin Roles:** assign the standard **Read-Only Administrator** role, and no
   other. Even if a write scope were granted by mistake, this role cannot write.
7. **Store the private key in Azure Key Vault**, then delete the local copy:

   ```bash
   az keyvault secret set --vault-name <vault> --name okta-mcp-private-key \
     --file okta-mcp-key.pem --content-type application/x-pem-file
   rm -P okta-mcp-key.pem   # macOS; use `shred -u` on Linux
   ```

## Step 2: Custom authorization server (inbound credential)

The server accepts a token only from this issuer, for this audience, with this scope
(SPEC §3). A dedicated server keeps these tokens from being valid anywhere else.

> Custom authorization servers need Okta **API Access Management**. Confirm your org has it.

1. *Security → API → Authorization Servers → Add*:
   - **Name:** `okta-mcp`
   - **Audience:** `api://okta-mcp` → `OKTA_MCP_AUTH_AUDIENCE`
   - Note the **Issuer URI** → `OKTA_MCP_AUTH_ISSUER`
     (e.g. `https://<org>.okta.com/oauth2/aus…`).
2. **Scopes → Add:** `okta-mcp.read`. Do not mark it as a default scope.
   → `OKTA_MCP_AUTH_REQUIRED_SCOPES=okta-mcp.read`
3. **Access Policies → Add:** assign it **only to the gateway's client** (step 3),
   not "All clients". Add one rule:
   - grant types: only the ones the gateway uses (check the gateway's documentation);
   - users: the `okta-mcp-readers` group (step 4);
   - scopes: `okta-mcp.read` only;
   - **access token lifetime: 5 minutes**; refresh tokens off unless the gateway requires them.

## Step 3: Claude Code as an AI agent, and the Agent Gateway resource

Configure these in the *AI Agents* / *Agent Gateway* areas of the Admin Console. The
beta UI may differ, so set these properties wherever they appear.

**How the tokens flow** (per Okta's Agent Gateway documentation). There are two tokens:
1. Claude Code signs in to the **gateway's** authorization server (Authorization Code +
   PKCE) and presents that token to the gateway.
2. On each tool call, the gateway does an **OAuth STS token exchange** with the org
   authorization server. Okta checks the **delegation link** and the **resource
   connection**, then gets a token for this server from the **`okta-mcp`** authorization
   server on the person's behalf. The person consents once, on first use. The gateway
   sends that second token to this server.

This server validates only the second token. That's why its issuer is `okta-mcp`, not
the gateway's authorization server, and why `cid` is the gateway's client, not Claude
Code's. The gateway does not use Cross App Access (ID-JAG) for this hop. See ADR 0004.

1. **Register Claude Code as an AI agent** in Universal Directory, with an **owner**
   (you) so it is never orphaned. Its client uses **Authorization Code + PKCE**,
   not a client secret.
2. **Add this MCP server as a gateway resource:**
   - URL: `OKTA_MCP_PUBLIC_URL` (`https://<host>/mcp`);
   - authentication: OAuth via the `okta-mcp` authorization server, scope `okta-mcp.read`;
   - **tool selection:** enable only the read tools you need (the server exposes
     at most the read-only allowlist anyway).
3. **Create the delegation link** from the AI agent to the gateway, and an **active
   resource connection** from the gateway to this server, so only this agent can reach
   this server through the gateway.
4. Note the **client ID the gateway presents** in its tokens. You'll set it as
   `OKTA_MCP_AUTH_ALLOWED_CLIENT_IDS` in step 5.

## Step 4: People and sign-on

1. **Group:** create `okta-mcp-readers` with exactly the three admins, and assign it
   to the AI agent's app and the access policy rule (step 2.3).
2. **Authentication policy** on that app: require **phishing-resistant MFA**
   (Okta FastPass or FIDO2/WebAuthn), and a short re-authentication interval.
3. Turn on **Okta System Log** alerting for changes to the service app, the
   authorization server and the group. Any change there changes who can read your
   directory.

## Step 5: Verify in the preview org (before production)

The gateway's beta documentation does not say what its downstream tokens contain.
Check these with a real call through the gateway:

- [ ] **A tool call through the gateway succeeds.** This proves the org accepts the
      server's DPoP-bound service token. If every call fails with an Okta auth
      error, check the DPoP setting in step 1.4.
- [ ] **Issuer and audience** match `OKTA_MCP_AUTH_ISSUER` / `OKTA_MCP_AUTH_AUDIENCE`
      (otherwise the server returns `401`).
- [ ] **`cid`:** deploy first with `OKTA_MCP_AUTH_ALLOWED_CLIENT_IDS` set to a dummy
      value. The server logs `client id '<cid>' not in allowlist` for each refused
      token. Set the variable to that value and redeploy. The cid is Okta-verified
      and not secret; the token itself is never logged.
- [ ] **`sub` identifies the human admin**, not the agent or the gateway: check the
      `audit` log line of a tool call. If it doesn't, per-person attribution needs
      another claim (for example `uid`); note it in SECURITY.md.
- [ ] A user **outside** `okta-mcp-readers` is refused by Okta before reaching the server.
- [ ] A **write** request (e.g. asking the agent to deactivate a user) fails: the
      tool doesn't exist on the server.
- [ ] `fetch_all` on a large list stops at `OKTA_MCP_MAX_PAGES` and says so.
- [ ] The service app's System Log entries show the expected read calls only.

## Spike: per-person access (ADR 0004, preview org only)

[ADR 0004](adr/0004-okta-decides-tool-access.md) (Proposed) moves the decision about **who
may use which read tools** into Okta, through a `groups` claim. Before any code is written,
this spike checks that Agent Gateway delivers a **per-person** token from this server's
authorization server. Do it in the preview org after steps 1–4.

**Set up:**
1. Create two groups: `okta-mcp.users.read` and `okta-mcp.logs.read`. Create two test
   users: **A** in the first group, **B** in the second. Add both to `okta-mcp-readers`.
2. On the `okta-mcp` authorization server, *Claims → Add claim*:
   - name `okta_mcp_groups`, include in **Access Token**;
   - value type **Groups**, filter **Starts with** `okta-mcp.`;
   - include in any scope.

**Check:**
- [ ] **Token Preview** (on the `okta-mcp` authorization server). Pick the client the
      gateway uses, then user A, then user B, with scope `okta-mcp.read`.
      `okta_mcp_groups` must be `["okta-mcp.users.read"]` for A and
      `["okta-mcp.logs.read"]` for B.
- [ ] **Through the gateway:** A and B each run one tool from Claude Code. Each person
      consents once the first time. Then:
  - In the server's `audit` lines (deploy/k8s README query), the two calls show
    **different `sub`/`uid`**, and `cid` is the gateway's client.
  - Note any `act` and `sub_profile` values.
- [ ] **System Log:** for each call, look for an access-token grant by the `okta-mcp`
      authorization server to the gateway's client, for that user.
- [ ] Record `iss`, `aud` and `cid` (they must match the server's settings) and the
      consent behaviour.

**Result:**
- **Pass** if all three checks agree that tokens are issued per person by this
  authorization server. Tell Claude, which starts the code work. After the code ships,
  repeat with A and B:
  - each sees and runs only their area's tools;
  - removing A from the group denies A within 5 minutes;
  - note whether the gateway shows each person their own tool list or a cached one.
- **Fail** if the server sees the same `sub` for both users, a `sub` equal to a client
  ID, or `401` because of the issuer. Then ADR 0004 is Rejected and access stays
  gateway-wide (tool selection).

## Key rotation

Rotate the service-app key at least yearly, and immediately if it may be exposed:

1. Generate a new key pair (step 1.1). Add the new public key to the app **alongside** the old one.
2. Update the Key Vault secret and set `OKTA_KEY_ID` to the new KID in the ConfigMap.
3. Restart the deployment (`kubectl rollout restart deployment/okta-mcp-server -n okta-mcp`).
   Confirm tool calls succeed.
4. **Deactivate and delete the old key** in Okta.
