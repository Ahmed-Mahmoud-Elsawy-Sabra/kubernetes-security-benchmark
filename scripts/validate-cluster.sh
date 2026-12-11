#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
require_cluster

log "Node status"
kubectl get nodes -o wide
NOT_READY="$(kubectl get nodes --no-headers | awk '$2 != "Ready" {print $1}')"
[[ -z "$NOT_READY" ]] || die "Nodes not Ready: ${NOT_READY}"

log "CoreDNS pods and labels"
kubectl get pods -n kube-system -l k8s-app=kube-dns --show-labels
log "CNI pods"
kubectl get pods -A -o wide | grep -Ei 'cilium|calico|tigera' || true
log "Metrics API (optional for kubectl top)"
kubectl get apiservices | grep metrics || true
log "Validation complete. Verify that exactly one primary CNI is installed."
