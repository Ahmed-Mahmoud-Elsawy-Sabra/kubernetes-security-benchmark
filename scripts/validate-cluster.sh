#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

require_cluster

if has_calico; then
  die "Calico resources detected (calico-system, tigera-operator, or calico-node); this study uses a clean Cilium-only cluster."
fi

for node in cp-1 worker-1 worker-2; do
  kubectl get node "$node" >/dev/null 2>&1 || die "Expected node ${node} was not found."
  status="$(kubectl get node "$node" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')"
  [[ "$status" == "True" ]] || die "Node ${node} is not Ready (Ready=${status:-missing})."
done

kubectl get daemonset cilium -n kube-system >/dev/null 2>&1 || die "Cilium DaemonSet was not found in kube-system."
desired="$(kubectl get daemonset cilium -n kube-system -o jsonpath='{.status.desiredNumberScheduled}')"
ready="$(kubectl get daemonset cilium -n kube-system -o jsonpath='{.status.numberReady}')"
[[ -n "$desired" && "$desired" -gt 0 ]] || die "Cilium DaemonSet reports no desired pods."
[[ "$ready" == "$desired" ]] || die "Cilium DaemonSet is not fully ready (${ready}/${desired})."

kubectl get pods -n kube-system -l k8s-app=kube-dns --no-headers 2>/dev/null | grep -q . \
  || die "No CoreDNS pods matched k8s-app=kube-dns."

log "Cluster validation passed: cp-1/worker-1/worker-2 Ready, Cilium ${ready}/${desired} ready, CoreDNS present, no Calico."
kubectl get nodes -o wide
