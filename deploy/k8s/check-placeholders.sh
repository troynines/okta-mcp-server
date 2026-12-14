#!/usr/bin/env bash
# Refuses to continue while any REPLACE_ placeholder remains in the manifests,
# so a half-configured deployment never reaches the cluster.
set -euo pipefail
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if grep -rn --include='*.yaml' 'REPLACE_' "$dir"; then
  echo "ERROR: fill in every REPLACE_ placeholder above before deploying." >&2
  exit 1
fi
echo "No placeholders left."
