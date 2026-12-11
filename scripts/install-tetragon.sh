#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
need helm
require_cluster
kubectl get daemonset cilium -n kube-system >/dev/null 2>&1 || die "Tetragon case E expects a Cilium cluster."
if kubectl get daemonset falco -n falco >/dev/null 2>&1; then die "Falco is already installed; run one runtime tool per primary condition."; fi

helm repo add cilium https://helm.cilium.io/ >/dev/null 2>&1 || true
helm repo update cilium
helm upgrade --install tetragon cilium/tetragon \
  --version "$TETRAGON_CHART_VERSION" \
  --namespace kube-system

kubectl rollout status daemonset/tetragon -n kube-system --timeout=10m
kubectl wait --for=condition=Established crd/tracingpolicies.cilium.io --timeout=2m
kubectl apply -f "${REPO_ROOT}/manifests/runtime/tetragon-exec-observe.yaml"
log "Tetragon ${TETRAGON_CHART_VERSION} is ready with observation-only execve tracing."
