#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

[[ $# -eq 1 ]] || die "Usage: $0 <case_id>"
CASE_ID="$1"
if [[ "$CASE_ID" =~ ^[A-E]$ ]]; then
  die "Legacy letter case IDs are not valid. Valid case IDs: base, np, falco, tetragon, np-falco, np-tetragon."
fi
require_case_id "$CASE_ID"

require_cluster
require_cilium
need helm

NETWORK_POLICY="$(case_network_policy "$CASE_ID")"
RUNTIME="$(case_runtime "$CASE_ID")"
TETRAGON_POLICY="research-python-exec-observe"

falco_daemonset_present() { kubectl get daemonset falco -n falco >/dev/null 2>&1; }
tetragon_daemonset_present() { kubectl get daemonset tetragon -n kube-system >/dev/null 2>&1; }

uninstall_falco() {
  if has_helm_release falco falco; then
    log "Uninstalling Helm release falco in namespace falco."
    helm uninstall falco -n falco >/dev/null
  fi
  if falco_daemonset_present; then
    kubectl delete daemonset falco -n falco --ignore-not-found --wait=true >/dev/null
  fi
}

uninstall_tetragon() {
  if has_helm_release tetragon kube-system; then
    log "Uninstalling Helm release tetragon in namespace kube-system."
    helm uninstall tetragon -n kube-system >/dev/null
  fi
  if tetragon_daemonset_present; then
    kubectl delete daemonset tetragon -n kube-system --ignore-not-found --wait=true >/dev/null
  fi
  clear_tracing_policies
}

tracing_policies() {
  tracing_policy_crd_present || return 0
  kubectl get tracingpolicies.cilium.io -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null \
    | sed '/^$/d' | sort || true
}

tenant_network_policies() {
  local namespace="$1"
  kubectl get networkpolicy -n "$namespace" \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null \
    | sed '/^$/d' | sort || true
}

log "Reconciling case ${CASE_ID}: network_policy=${NETWORK_POLICY}, runtime=${RUNTIME}."

if [[ "$NETWORK_POLICY" == "on" ]]; then
  "${SCRIPT_DIR}/apply-network-policies.sh" apply
else
  "${SCRIPT_DIR}/apply-network-policies.sh" remove
fi

case "$RUNTIME" in
  none)
    uninstall_falco
    uninstall_tetragon
    ;;
  falco)
    uninstall_tetragon
    "${SCRIPT_DIR}/install-falco.sh"
    ;;
  tetragon)
    uninstall_falco
    clear_tracing_policies
    "${SCRIPT_DIR}/install-tetragon.sh"
    ;;
  *)
    die "Unexpected runtime ${RUNTIME} for case ${CASE_ID}."
    ;;
esac

# Final verification: the recorded state must match the case exactly.
case "$RUNTIME" in
  none)
    falco_daemonset_present && die "Verification failed: Falco DaemonSet is still present in case ${CASE_ID}."
    has_helm_release falco falco && die "Verification failed: Falco Helm release is still present in case ${CASE_ID}."
    tetragon_daemonset_present && die "Verification failed: Tetragon DaemonSet is still present in case ${CASE_ID}."
    has_helm_release tetragon kube-system && die "Verification failed: Tetragon Helm release is still present in case ${CASE_ID}."
    ;;
  falco)
    falco_daemonset_present || die "Verification failed: Falco DaemonSet is missing in case ${CASE_ID}."
    has_helm_release falco falco || die "Verification failed: Falco Helm release is missing in case ${CASE_ID}."
    tetragon_daemonset_present && die "Verification failed: Tetragon DaemonSet is present in a falco case."
    has_helm_release tetragon kube-system && die "Verification failed: Tetragon Helm release is present in a falco case."
    ;;
  tetragon)
    tetragon_daemonset_present || die "Verification failed: Tetragon DaemonSet is missing in case ${CASE_ID}."
    has_helm_release tetragon kube-system || die "Verification failed: Tetragon Helm release is missing in case ${CASE_ID}."
    falco_daemonset_present && die "Verification failed: Falco DaemonSet is present in a tetragon case."
    has_helm_release falco falco && die "Verification failed: Falco Helm release is present in a tetragon case."
    ;;
esac

observed_policies="$(tracing_policies)"
if [[ "$RUNTIME" == "tetragon" ]]; then
  [[ "$observed_policies" == "$TETRAGON_POLICY" ]] || die \
    "Verification failed: TracingPolicies are [${observed_policies//$'\n'/, }], expected exactly [${TETRAGON_POLICY}]."
else
  [[ -z "$observed_policies" ]] || die \
    "Verification failed: unexpected TracingPolicies [${observed_policies//$'\n'/, }] in a ${RUNTIME} case."
fi

for namespace in tenant-a tenant-b tenant-c; do
  observed="$(tenant_network_policies "$namespace")"
  if [[ "$NETWORK_POLICY" == "on" ]]; then
    expected=$'allow-dns-egress\nallow-same-tenant\ndefault-deny-all'
  else
    expected=""
  fi
  [[ "$observed" == "$expected" ]] || die \
    "Verification failed: NetworkPolicies in ${namespace} are [${observed//$'\n'/, }], expected [${expected//$'\n'/, }]."
done

log "Case ${CASE_ID} reconciled and verified (network_policy=${NETWORK_POLICY}, runtime=${RUNTIME})."
