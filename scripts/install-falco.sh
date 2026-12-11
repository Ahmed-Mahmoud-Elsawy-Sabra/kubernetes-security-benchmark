#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
need helm
require_cluster
kubectl get daemonset cilium -n kube-system >/dev/null 2>&1 || die "Falco case D expects a Cilium cluster."
if kubectl get daemonset tetragon -n kube-system >/dev/null 2>&1; then die "Tetragon is already installed; run one runtime tool per primary condition."; fi

helm repo add falcosecurity https://falcosecurity.github.io/charts/ >/dev/null 2>&1 || true
helm repo update falcosecurity
helm upgrade --install falco falcosecurity/falco \
  --version "$FALCO_CHART_VERSION" \
  --namespace falco --create-namespace \
  --values "${REPO_ROOT}/runtime/falco-values.yaml"

kubectl rollout status daemonset/falco -n falco --timeout=10m
log "Falco ${FALCO_CHART_VERSION} is ready."
