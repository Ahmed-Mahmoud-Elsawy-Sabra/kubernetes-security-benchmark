#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
require_cluster

# Check the common CoreDNS selector before applying egress DNS rules.
if ! kubectl get pods -n kube-system -l k8s-app=kube-dns --no-headers 2>/dev/null | grep -q .; then
  log "WARNING: no CoreDNS pods matched k8s-app=kube-dns. Inspect: kubectl get pods -n kube-system --show-labels"
  die "Fix manifests/networkpolicy/allow-dns.yaml selectors before applying policies."
fi

kubectl apply -f "${REPO_ROOT}/manifests/networkpolicy/default-deny.yaml"
kubectl apply -f "${REPO_ROOT}/manifests/networkpolicy/allow-dns.yaml"
kubectl apply -f "${REPO_ROOT}/manifests/networkpolicy/allow-same-tenant.yaml"
kubectl get networkpolicy -A
log "Standard Kubernetes NetworkPolicies applied to all three tenants."
