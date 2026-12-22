#!/usr/bin/env bash
# Install the candidate monitoring stack (Prometheus on cp-1 + node_exporter on
# every node) used for protocol §11.2 resource metrics.
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

need kubectl
require_cluster

PROMETHEUS_CONFIG="${REPO_ROOT}/monitoring/prometheus/prometheus.yml"
MONITORING_MANIFESTS="${REPO_ROOT}/monitoring/kubernetes"

[[ -f "${PROMETHEUS_CONFIG}" ]] || die "Missing Prometheus configuration: ${PROMETHEUS_CONFIG}"

kubectl apply -f "${MONITORING_MANIFESTS}/namespace.yaml"
kubectl apply -f "${MONITORING_MANIFESTS}/rbac.yaml"

# The ConfigMap is generated from the version-controlled configuration file so
# the deployed scrape configuration always matches the repository.
kubectl create configmap prometheus-config \
  --namespace monitoring \
  --from-file=prometheus.yml="${PROMETHEUS_CONFIG}" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl apply -f "${MONITORING_MANIFESTS}/node-exporter.yaml"
kubectl apply -f "${MONITORING_MANIFESTS}/prometheus.yaml"

kubectl rollout status daemonset/node-exporter -n monitoring --timeout=5m
kubectl rollout status deployment/prometheus -n monitoring --timeout=5m

query="$(kubectl get --raw "/api/v1/namespaces/monitoring/services/prometheus:9090/proxy/api/v1/query?query=vector%281%29" 2>/dev/null || true)"
if [[ "${query}" != *'"status":"success"'* ]]; then
  die "Prometheus query API did not return status=success through the service proxy."
fi

log "Monitoring installed: Prometheus ${PROMETHEUS_IMAGE} on cp-1 and node_exporter ${NODE_EXPORTER_IMAGE} on all nodes."
