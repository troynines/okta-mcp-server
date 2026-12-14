# Deploying to AKS

Kubernetes manifests for the remote, read-only server ([ADR 0001](../../docs/adr/0001-remote-read-only-transport.md),
[ADR 0003](../../docs/adr/0003-egress-limits-and-deployment-hardening.md)). The
requirements they implement are in [SPEC.md §10](../../SPEC.md), and CI checks them
(`tests/remote/test_deployment_hardening.py`). Do the Okta side first:
[docs/okta-tenant-setup.md](../../docs/okta-tenant-setup.md).

| File | What it does |
| --- | --- |
| `namespace.yaml` | `okta-mcp` namespace with Pod Security **restricted** enforced |
| `serviceaccount.yaml` | Workload Identity binding to a user-assigned managed identity; no API token mounted |
| `secretproviderclass.yaml` | Mounts the Okta private key from Key Vault as a file (never a Kubernetes Secret) |
| `configmap.yaml` | All non-secret settings (validated by the server at startup) |
| `deployment.yaml` | 2 replicas, non-root UID 10001, read-only root FS, all capabilities dropped, probes, limits |
| `service.yaml` | ClusterIP only |
| `ingress.yaml` | TLS; exposes only `/mcp` and its OAuth protected-resource metadata |
| `networkpolicy.yaml` | Default deny; ingress from the ingress controller; egress DNS + HTTPS to public IPs |
| `pdb.yaml` | Keeps one pod up during node maintenance |
| `kustomization.yaml` | Ties them together and pins the image **by digest** |

## Prerequisites (Azure)

You need the following. Every value goes into a `REPLACE_` placeholder.

- AKS with the **OIDC issuer**, **Workload Identity** and the **Azure Key Vault
  provider for Secrets Store CSI Driver** add-on enabled, and a network policy
  engine (Azure CNI powered by Cilium recommended, so FQDN egress rules are possible later).
- A **Key Vault** (Azure RBAC mode) holding the PEM key as a *secret* (runbook step 1.7).
- A **user-assigned managed identity** with only **Key Vault Secrets User** on that
  vault, plus a **federated credential** for subject
  `system:serviceaccount:okta-mcp:okta-mcp-server`.
- An **ACR** the cluster can pull from, an **ingress controller**, and a **TLS
  certificate** for the public host (e.g. cert-manager or Key Vault).
  `networkpolicy.yaml` admits traffic from the controller's **namespace**, which
  fits an in-cluster controller (ingress-nginx, application routing add-on). With
  **Application Gateway (AGIC) or Application Gateway for Containers**, traffic
  comes from the gateway's subnet: swap the `namespaceSelector` for an `ipBlock` of
  that subnet, or the pods will be unreachable.

## Build, push, deploy

```bash
# 1. Build and push. Use the digest, never a tag, in kustomization.yaml.
az acr login --name <registry>
docker build -t <registry>.azurecr.io/okta-mcp-server:<version> .
docker push <registry>.azurecr.io/okta-mcp-server:<version>
docker buildx imagetools inspect <registry>.azurecr.io/okta-mcp-server:<version>   # copy the sha256 digest

# 2. Fill in every REPLACE_ placeholder (Okta values come from the runbook).
grep -rn REPLACE_ deploy/k8s

# 3. Refuse to continue while any placeholder remains, then review and apply.
./deploy/k8s/check-placeholders.sh
kubectl kustomize deploy/k8s | less
kubectl apply -k deploy/k8s

# 4. Check it started read-only.
kubectl -n okta-mcp rollout status deploy/okta-mcp-server
kubectl -n okta-mcp logs deploy/okta-mcp-server | grep -E 'read-only|Serving'
```

A healthy start logs `[read-only] Verified: N tool(s) exposed, all read-only`. If
the configuration is unsafe or incomplete, the pod exits with code 1 and logs the
reason (SPEC §2). It does not start in a degraded mode.

## Audit log shipping

Each tool call writes one JSON line to stdout with `record.extra.audit = true`
(SPEC §7). It contains the caller (`sub`, `cid`, `uid`), the tool, the outcome and
the duration, and argument **names** only. With **Container insights** these lines
land in the `ContainerLogV2` table of your Log Analytics workspace. `LogMessage`
is a dynamic column, so the fields can be queried directly:

```kusto
// Every tool call, newest first
ContainerLogV2
| where PodNamespace == "okta-mcp" and ContainerName == "okta-mcp-server"
| where LogMessage.record.extra.audit == true
| extend a = LogMessage.record.extra
| project TimeGenerated, sub = tostring(a.sub), uid = tostring(a.uid), cid = tostring(a.cid),
          tool = tostring(a.tool), outcome = tostring(a.outcome), duration_ms = todouble(a.duration_ms)
| order by TimeGenerated desc
```

Suggested **alert rules** (log search alerts; these need the Analytics tier, not Basic):

```kusto
// 1. Refused calls: denied/exception outcomes, or tokens rejected at the door.
ContainerLogV2
| where PodNamespace == "okta-mcp"
| where (LogMessage.record.extra.audit == true and tostring(LogMessage.record.extra.outcome) in ("denied", "exception"))
     or tostring(LogMessage.text) has "Inbound token rejected"
| summarize count() by bin(TimeGenerated, 5m)
// alert when count > 0

// 2. Unusual volume from one person (possible prompt-injected bulk read).
ContainerLogV2
| where PodNamespace == "okta-mcp" and LogMessage.record.extra.audit == true
| summarize calls = count() by sub = tostring(LogMessage.record.extra.sub), bin(TimeGenerated, 15m)
| where calls > 100   // tune after a week of normal use
```

Set the workspace **retention** to your audit requirement (for example 1 year), and
limit who can read the table: these lines name the people who looked up whom.

## What this does not cover yet

- **FQDN egress filtering.** NetworkPolicy allows HTTPS to any public IP. Restrict
  it to `<org>.okta.com` with Cilium FQDN policy or Azure Firewall.
- **Ingress source restriction** to Okta's egress IP ranges, and request rate
  limits. Both are ingress-controller specific.
- **Image signing and admission verification** (e.g. Notation + Ratify).
