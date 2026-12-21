#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

need helm
require_cluster
require_cilium

TETRAGON_POLICY="research-python-exec-observe"

if has_falco; then
  die "Falco is already installed; run one runtime observation tool per case (configure-case.sh reconciles exclusivity)."
fi

helm repo add cilium https://helm.cilium.io/ >/dev/null 2>&1 || true
helm repo update cilium
helm upgrade --install tetragon cilium/tetragon \
  --version "$TETRAGON_CHART_VERSION" \
  --namespace kube-system

kubectl rollout status daemonset/tetragon -n kube-system --timeout=10m
kubectl wait --for=condition=Established crd/tracingpolicies.cilium.io --timeout=2m

# Reconcile TracingPolicies: keep only the single observation-only research policy.
existing="$(kubectl get tracingpolicies.cilium.io -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null || true)"
while IFS= read -r name; do
  [[ -n "$name" ]] || continue
  if [[ "$name" != "$TETRAGON_POLICY" ]]; then
    kubectl delete tracingpolicies.cilium.io "$name" --ignore-not-found >/dev/null
    log "Deleted non-research TracingPolicy ${name}."
  fi
done <<< "$existing"

kubectl apply -f "${REPO_ROOT}/manifests/runtime/tetragon-exec-observe.yaml"
kubectl get tracingpolicies.cilium.io
log "Tetragon ${TETRAGON_CHART_VERSION} is installed with observation-only execve tracing (${TETRAGON_POLICY})."
