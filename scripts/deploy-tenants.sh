#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

require_cluster
find_python

GENERATOR_SOURCE="${REPO_ROOT}/manifests/workloads/probe-generator/probe_generator.py"
[[ -f "$GENERATOR_SOURCE" ]] || die "Missing generator program: ${GENERATOR_SOURCE}"

log "Applying tenant namespaces and workloads."
kubectl apply -f "${REPO_ROOT}/manifests/networkpolicy/namespaces.yaml"
kubectl create configmap probe-generator-code \
  -n tenant-a \
  --from-file=probe_generator.py="${GENERATOR_SOURCE}" \
  --dry-run=client -o yaml \
  | kubectl apply -f -
kubectl apply -f "${REPO_ROOT}/manifests/workloads/tenant-workloads.yaml"
kubectl apply -f "${REPO_ROOT}/manifests/workloads/probe-generator.yaml"

DEPLOYMENTS=(
  "tenant-a/web-w1"
  "tenant-a/web-w2"
  "tenant-a/probe-generator"
  "tenant-b/web"
  "tenant-b/test-client"
  "tenant-c/web"
  "tenant-c/test-client"
)
for entry in "${DEPLOYMENTS[@]}"; do
  namespace="${entry%%/*}"
  name="${entry##*/}"
  kubectl rollout status "deployment/${name}" -n "$namespace" --timeout=5m
done

log "Tenant workloads are ready. Fortio runs as per-window Jobs; manifests/workloads/fortio-client.yaml is a template only."
