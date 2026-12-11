#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
require_cluster

kubectl apply -f "${REPO_ROOT}/manifests/networkpolicy/namespaces.yaml"
for ns in tenant-a tenant-b tenant-c; do
  log "Deploying web service and client in ${ns}."
  kubectl apply -n "$ns" -f "${REPO_ROOT}/manifests/workloads/tenant-workloads.yaml"
done
kubectl apply -f "${REPO_ROOT}/manifests/workloads/runtime-tester.yaml"

for ns in tenant-a tenant-b tenant-c; do
  kubectl rollout status deployment/web -n "$ns" --timeout=5m
  kubectl wait --for=condition=Ready pod/test-client -n "$ns" --timeout=5m
done
kubectl rollout status deployment/runtime-tester -n tenant-a --timeout=5m
log "Tenant workloads are ready."
