#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

need helm
require_cluster

if has_calico; then
  die "Calico resources detected. Do not install Cilium over a Calico cluster; rebuild a clean cluster."
fi

helm repo add cilium https://helm.cilium.io/ >/dev/null 2>&1 || true
helm repo update cilium
helm upgrade --install cilium cilium/cilium \
  --version "$CILIUM_VERSION" \
  --namespace kube-system \
  --set kubeProxyReplacement=false \
  --set routingMode=tunnel \
  --set tunnelProtocol=vxlan \
  --set hubble.enabled=false \
  --set hubble.relay.enabled=false \
  --set hubble.ui.enabled=false \
  --set ipam.mode=cluster-pool \
  --set-string "ipam.operator.clusterPoolIPv4PodCIDRList[0]=${POD_CIDR}" \
  --set ipam.operator.clusterPoolIPv4MaskSize=24

kubectl rollout status daemonset/cilium -n kube-system --timeout=10m
kubectl get nodes -o wide
log "Cilium ${CILIUM_VERSION} is installed with Hubble disabled; verify with: cilium status --wait"
