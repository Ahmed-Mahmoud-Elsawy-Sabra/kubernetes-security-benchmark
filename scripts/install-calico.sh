#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
require_cluster

if kubectl get daemonset -n kube-system cilium >/dev/null 2>&1 || kubectl get pods -n kube-system -l k8s-app=cilium >/dev/null 2>&1; then
  die "Cilium resources detected. Do not install Calico over a Cilium cluster; rebuild a clean cluster."
fi

CRD_URL="https://raw.githubusercontent.com/projectcalico/calico/${CALICO_VERSION}/manifests/v3_projectcalico_org.yaml"
OPERATOR_URL="https://raw.githubusercontent.com/projectcalico/calico/${CALICO_VERSION}/manifests/tigera-operator.yaml"

log "Applying Calico CRDs for ${CALICO_VERSION}."
kubectl apply -f "$CRD_URL"
kubectl apply -f "$OPERATOR_URL"
kubectl rollout status deployment/tigera-operator -n tigera-operator --timeout=5m

log "Applying Calico Installation with Pod CIDR ${POD_CIDR}."
TMP_INSTALL="$(mktemp)"
trap 'rm -f "$TMP_INSTALL"' EXIT
sed "s|__POD_CIDR__|${POD_CIDR}|g" "${REPO_ROOT}/manifests/calico-installation.yaml" > "$TMP_INSTALL"
kubectl apply -f "$TMP_INSTALL"

kubectl rollout status daemonset/calico-node -n calico-system --timeout=15m
kubectl get tigerastatus
kubectl get pods -n calico-system -o wide
log "Calico is installed. Confirm all nodes are Ready before testing."
