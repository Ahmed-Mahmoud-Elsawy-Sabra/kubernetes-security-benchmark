#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
need kubectl
need helm
printf 'Kubernetes client/server:\n'
kubectl version --client
kubectl version -o yaml 2>/dev/null | grep -E 'gitVersion|platform' || true
printf '\nHost kernel: '; uname -r
printf 'Container runtime:\n'; kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status.nodeInfo.containerRuntimeVersion}{"\n"}{end}' 2>/dev/null || true
printf '\nHelm releases:\n'; helm list -A
printf '\nConfigured chart versions: Cilium=%s Calico=%s Falco=%s Tetragon=%s\n' "$CILIUM_VERSION" "$CALICO_VERSION" "$FALCO_CHART_VERSION" "$TETRAGON_CHART_VERSION"
