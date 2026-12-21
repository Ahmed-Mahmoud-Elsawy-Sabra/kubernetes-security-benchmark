#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

need helm
require_cluster
require_cilium

if has_tetragon; then
  die "Tetragon is already installed; run one runtime observation tool per case (configure-case.sh reconciles exclusivity)."
fi

helm repo add falcosecurity https://falcosecurity.github.io/charts/ >/dev/null 2>&1 || true
helm repo update falcosecurity
helm upgrade --install falco falcosecurity/falco \
  --version "$FALCO_CHART_VERSION" \
  --namespace falco --create-namespace \
  --values "${REPO_ROOT}/runtime/falco-values.yaml"

kubectl rollout status daemonset/falco -n falco --timeout=10m
log "Falco ${FALCO_CHART_VERSION} is installed in observation-only matched-scope mode."
