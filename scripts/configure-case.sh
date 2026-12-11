#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
require_cluster
CASE_ID="${1:-}"
[[ "$CASE_ID" =~ ^[A-E]$ ]] || die "Usage: $0 A|B|C|D|E (deploy tenants first)"

has_cilium() { kubectl get daemonset cilium -n kube-system >/dev/null 2>&1; }
has_calico() { kubectl get daemonset calico-node -n calico-system >/dev/null 2>&1; }
has_runtime() {
  kubectl get daemonset falco -n falco >/dev/null 2>&1 || kubectl get daemonset tetragon -n kube-system >/dev/null 2>&1
}

case "$CASE_ID" in
  A)
    has_cilium || die "Case A requires Cilium as the base CNI."
    has_runtime && die "Runtime tool found. Use a clean Cilium cluster for A."
    for ns in tenant-a tenant-b tenant-c; do
      existing="$(kubectl get networkpolicy -n "$ns" -o name 2>/dev/null || true)"
      [[ -z "$existing" ]] || die "NetworkPolicies already exist in ${ns}. Use a clean cluster for A."
    done
    log "Case A configured: Cilium base CNI, no NetworkPolicies, no runtime tool."
    ;;
  B)
    has_calico || die "Case B requires a Calico cluster."
    has_cilium && die "Cilium resources detected; rebuild a clean cluster for Calico."
    has_runtime && die "Runtime tool found. Use a clean Calico cluster for B."
    "${SCRIPT_DIR}/apply-network-policies.sh"
    log "Case B configured: Calico + standard Kubernetes NetworkPolicies."
    ;;
  C)
    has_cilium || die "Case C requires a Cilium cluster."
    has_calico && die "Calico resources detected; rebuild a clean cluster for Cilium."
    has_runtime && die "Runtime tool found. Use a clean Cilium cluster for C."
    "${SCRIPT_DIR}/apply-network-policies.sh"
    log "Case C configured: Cilium + standard Kubernetes NetworkPolicies."
    ;;
  D)
    has_cilium || die "Case D requires a Cilium cluster."
    has_calico && die "Calico resources detected; rebuild a clean cluster for Cilium."
    "${SCRIPT_DIR}/apply-network-policies.sh"
    "${SCRIPT_DIR}/install-falco.sh"
    log "Case D configured: Cilium + standard NetworkPolicies + Falco."
    ;;
  E)
    has_cilium || die "Case E requires a Cilium cluster."
    has_calico && die "Calico resources detected; rebuild a clean cluster for Cilium."
    "${SCRIPT_DIR}/apply-network-policies.sh"
    "${SCRIPT_DIR}/install-tetragon.sh"
    log "Case E configured: Cilium + standard NetworkPolicies + Tetragon."
    ;;
esac
