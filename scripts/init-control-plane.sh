#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

need kubeadm
need sudo

CNI="${1:-}"
[[ "$CNI" == "cilium" || "$CNI" == "calico" ]] || die "Usage: $0 cilium|calico"
[[ ! -e /etc/kubernetes/admin.conf ]] || die "This node already appears initialized. Use a clean node/cluster for a new condition."

if [[ "$CNI" == "cilium" ]]; then
  log "Initializing control plane for Cilium (no kubeadm podSubnet; see Cilium kubeadm guide)."
  sudo kubeadm init --cri-socket "$CONTAINERD_SOCKET"
else
  log "Initializing control plane for Calico with pod CIDR ${POD_CIDR}."
  sudo kubeadm init --pod-network-cidr="$POD_CIDR" --cri-socket "$CONTAINERD_SOCKET"
fi

mkdir -p "$HOME/.kube"
sudo cp /etc/kubernetes/admin.conf "$HOME/.kube/config"
sudo chown "$(id -u):$(id -g)" "$HOME/.kube/config"
chmod 600 "$HOME/.kube/config"

log "Control plane initialized. Join workers using the kubeadm join command printed above."
log "After worker nodes join, run scripts/install-${CNI}.sh."
