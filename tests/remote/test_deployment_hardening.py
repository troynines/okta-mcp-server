# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Static checks on the Dockerfile, compose file and AKS manifests (SPEC §10).

These files are not executed by the unit tests, so a careless edit (dropping
readOnlyRootFilesystem, running as root, putting the key in an env var) would
otherwise reach the cluster unnoticed. Each test pins one SPEC §10 invariant.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
K8S = ROOT / "deploy" / "k8s"


def _k8s_objects() -> dict[str, dict]:
    """Every manifest object in deploy/k8s, keyed by 'Kind/name'."""
    objects: dict[str, dict] = {}
    for path in sorted(K8S.glob("*.yaml")):
        if path.name == "kustomization.yaml":
            continue
        for doc in yaml.safe_load_all(path.read_text()):
            if doc:
                objects[f"{doc['kind']}/{doc['metadata']['name']}"] = doc
    return objects


@pytest.fixture(scope="module")
def objects() -> dict[str, dict]:
    return _k8s_objects()


@pytest.fixture(scope="module")
def pod_spec(objects) -> dict:
    return objects["Deployment/okta-mcp-server"]["spec"]["template"]["spec"]


class TestImage:
    """SPEC §10.1: the image runs unprivileged, from locked dependencies."""

    dockerfile = (ROOT / "Dockerfile").read_text()

    def test_runs_as_fixed_non_root_uid(self):
        users = re.findall(r"^USER\s+(\S+)", self.dockerfile, re.MULTILINE)
        assert users, "Dockerfile must set USER"
        assert users[-1] == "10001:10001"

    def test_base_images_pinned_by_digest(self):
        refs = re.findall(r"^(?:FROM|ARG PYTHON_IMAGE=)\s*(\S+)", self.dockerfile, re.MULTILINE)
        external = [r for r in refs if r != "${PYTHON_IMAGE}"]
        assert external
        assert all("@sha256:" in r for r in external), external

    def test_no_unpinned_buildkit_frontend(self):
        # `# syntax=` pulls a frontend image at build time; it must be digest-pinned if present.
        for ref in re.findall(r"^#\s*syntax=(\S+)", self.dockerfile, re.MULTILINE):
            assert "@sha256:" in ref, ref

    def test_dependencies_installed_frozen_without_dev(self):
        syncs = re.findall(r"uv sync ([^\n]+)", self.dockerfile)
        assert syncs
        assert all("--frozen" in s and "--no-dev" in s for s in syncs)

    def test_no_plaintext_keyring_backend(self):
        assert "PYTHON_KEYRING_BACKEND" not in re.sub(r"#.*", "", self.dockerfile)

    def test_secrets_excluded_from_build_context(self):
        ignored = (ROOT / ".dockerignore").read_text().splitlines()
        for pattern in (".env", "*.pem", "*.key"):
            assert pattern in ignored


class TestPodSecurity:
    """SPEC §10.2: the pod meets the Pod Security 'restricted' profile and more."""

    def test_namespace_enforces_restricted(self, objects):
        labels = objects["Namespace/okta-mcp"]["metadata"]["labels"]
        assert labels["pod-security.kubernetes.io/enforce"] == "restricted"

    def test_pod_security_context(self, pod_spec):
        ctx = pod_spec["securityContext"]
        assert ctx["runAsNonRoot"] is True
        assert ctx["runAsUser"] == 10001
        assert ctx["seccompProfile"]["type"] == "RuntimeDefault"

    def test_container_security_context(self, pod_spec):
        for container in pod_spec["containers"]:
            ctx = container["securityContext"]
            assert ctx["readOnlyRootFilesystem"] is True
            assert ctx["allowPrivilegeEscalation"] is False
            assert ctx["capabilities"]["drop"] == ["ALL"]
            assert "add" not in ctx["capabilities"]

    def test_no_kubernetes_api_token(self, objects, pod_spec):
        assert pod_spec["automountServiceAccountToken"] is False
        assert objects["ServiceAccount/okta-mcp-server"]["automountServiceAccountToken"] is False

    def test_no_host_access(self, pod_spec):
        for key in ("hostNetwork", "hostPID", "hostIPC"):
            assert not pod_spec.get(key)
        assert all("hostPath" not in v for v in pod_spec["volumes"])

    def test_resource_limits_set(self, pod_spec):
        for container in pod_spec["containers"]:
            assert container["resources"]["limits"]["memory"]


class TestSecrets:
    """SPEC §10.3: the private key reaches the pod only as a read-only file from Key Vault."""

    def test_key_mounted_read_only_from_key_vault(self, pod_spec):
        csi = [v for v in pod_spec["volumes"] if "csi" in v]
        assert len(csi) == 1
        assert csi[0]["csi"]["driver"] == "secrets-store.csi.k8s.io"
        assert csi[0]["csi"]["readOnly"] is True
        mounts = [m for c in pod_spec["containers"] for m in c["volumeMounts"] if m["name"] == csi[0]["name"]]
        assert mounts and all(m.get("readOnly") is True for m in mounts)

    def test_key_not_synced_to_kubernetes_secret(self, objects):
        spc = objects["SecretProviderClass/okta-mcp-keyvault"]
        assert "secretObjects" not in spc["spec"]
        assert spc["spec"]["parameters"]["usePodIdentity"] == "false"

    def test_no_key_material_in_config(self, objects):
        data = objects["ConfigMap/okta-mcp-config"]["data"]
        assert "OKTA_PRIVATE_KEY" not in data
        assert data["OKTA_PRIVATE_KEY_FILE"].startswith("/mnt/okta-secrets/")
        assert data["OKTA_MCP_TRANSPORT"] == "streamable-http"
        assert data["OKTA_LOG_LEVEL"] not in ("DEBUG", "TRACE")

    def test_compose_mounts_key_as_secret_file(self):
        compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
        svc = compose["services"]["okta-mcp-server"]
        assert "OKTA_PRIVATE_KEY" not in svc["environment"]
        assert svc["environment"]["OKTA_PRIVATE_KEY_FILE"] == "/run/secrets/okta_private_key"
        assert svc["read_only"] is True
        assert svc["cap_drop"] == ["ALL"]
        assert all(p.startswith("127.0.0.1:") for p in svc["ports"])


class TestNetwork:
    """SPEC §10.4: default-deny networking; only the MCP endpoint is public."""

    def test_default_deny(self, objects):
        deny = objects["NetworkPolicy/default-deny-all"]["spec"]
        assert deny["podSelector"] == {}
        assert set(deny["policyTypes"]) == {"Ingress", "Egress"}
        assert "ingress" not in deny and "egress" not in deny

    def test_egress_excludes_private_ranges_and_imds(self, objects):
        egress = objects["NetworkPolicy/okta-mcp-server"]["spec"]["egress"]
        blocks = [to["ipBlock"] for rule in egress for to in rule["to"] if "ipBlock" in to]
        assert blocks
        for block in blocks:
            assert {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"} <= set(block["except"])

    def test_service_is_cluster_internal(self, objects):
        assert objects["Service/okta-mcp-server"]["spec"]["type"] == "ClusterIP"

    def test_ingress_is_tls_and_exposes_only_mcp(self, objects):
        spec = objects["Ingress/okta-mcp-server"]["spec"]
        assert spec["tls"]
        paths = {p["path"] for rule in spec["rules"] for p in rule["http"]["paths"]}
        assert paths == {"/mcp", "/.well-known/oauth-protected-resource"}
