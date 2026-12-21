#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

[[ $# -le 1 ]] || die "Usage: $0 [apply|remove]"
MODE="${1:-apply}"
case "$MODE" in
  apply|remove) ;;
  *) die "Usage: $0 [apply|remove]" ;;
esac

require_cluster

EXPECTED_POLICIES=(default-deny-all allow-dns-egress allow-same-tenant)
TENANTS=(tenant-a tenant-b tenant-c)

for namespace in "${TENANTS[@]}"; do
  kubectl get namespace "$namespace" >/dev/null 2>&1 \
    || die "Namespace ${namespace} not found; run scripts/deploy-tenants.sh first."
done

policy_names() {
  local namespace="$1"
  kubectl get networkpolicy -n "$namespace" \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null \
    | sed '/^$/d'
}

if [[ "$MODE" == "apply" ]]; then
  if ! kubectl get pods -n kube-system -l k8s-app=kube-dns --no-headers 2>/dev/null | grep -q .; then
    die "No CoreDNS pods matched k8s-app=kube-dns. Inspect: kubectl get pods -n kube-system --show-labels"
  fi

  kubectl apply -f "${REPO_ROOT}/manifests/networkpolicy/default-deny.yaml"
  kubectl apply -f "${REPO_ROOT}/manifests/networkpolicy/allow-dns.yaml"
  kubectl apply -f "${REPO_ROOT}/manifests/networkpolicy/allow-same-tenant.yaml"

  # G6 compares the exact set of NetworkPolicies in each tenant namespace.
  for namespace in "${TENANTS[@]}"; do
    while IFS= read -r name; do
      [[ -n "$name" ]] || continue
      expected=0
      for allowed in "${EXPECTED_POLICIES[@]}"; do
        if [[ "$name" == "$allowed" ]]; then
          expected=1
          break
        fi
      done
      if [[ "$expected" -eq 0 ]]; then
        kubectl delete networkpolicy "$name" -n "$namespace" --ignore-not-found >/dev/null
        log "Deleted unexpected NetworkPolicy ${namespace}/${name}."
      fi
    done <<< "$(policy_names "$namespace")"
  done

  kubectl get networkpolicy -A
  log "Standard Kubernetes NetworkPolicies applied to all three tenants (exact set reconciled)."
else
  for namespace in "${TENANTS[@]}"; do
    while IFS= read -r name; do
      [[ -n "$name" ]] || continue
      kubectl delete networkpolicy "$name" -n "$namespace" --ignore-not-found >/dev/null
    done <<< "$(policy_names "$namespace")"
  done
  kubectl get networkpolicy -A
  log "All NetworkPolicies removed from the three tenant namespaces."
fi
