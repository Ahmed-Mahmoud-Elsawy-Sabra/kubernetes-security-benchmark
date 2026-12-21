#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

need kubeadm
need sudo

[[ $# -eq 0 ]] || die "Usage: $0 (no arguments; Cilium is the only CNI in this design)."
[[ ! -e /etc/kubernetes/admin.conf ]] || die "This node already appears initialized. Use a clean node/cluster for a new condition."

log "Initializing control plane for Cilium (no kubeadm podSubnet; Cilium cluster-pool IPAM handles pod IPs from ${POD_CIDR})."
sudo kubeadm init --cri-socket "$CONTAINERD_SOCKET"

mkdir -p "$HOME/.kube"
sudo cp /etc/kubernetes/admin.conf "$HOME/.kube/config"
sudo chown "$(id -u):$(id -g)" "$HOME/.kube/config"
chmod 600 "$HOME/.kube/config"

log "Control plane initialized with the control-plane taint left in place."
log "Join workers using scripts/print-join-command.sh, then run scripts/install-cilium.sh."
