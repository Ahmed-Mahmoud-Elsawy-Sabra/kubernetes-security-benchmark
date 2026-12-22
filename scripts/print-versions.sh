#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

need kubectl
need helm

printf 'Kubernetes client/server:\n'
kubectl version --client -o yaml 2>/dev/null || kubectl version --client 2>/dev/null || true
kubectl version -o yaml 2>/dev/null || true
printf '\nHost kernel: '
uname -r
printf 'Container runtime:\n'
kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status.nodeInfo.containerRuntimeVersion}{"\n"}{end}' 2>/dev/null || true
printf '\nHelm releases (actual):\n'
helm list -A 2>/dev/null || true
printf '\nConfigured chart versions: Cilium=%s Falco=%s Tetragon=%s\n' \
  "$CILIUM_VERSION" "$FALCO_CHART_VERSION" "$TETRAGON_CHART_VERSION"
printf 'Pinned images: NGINX=%s BUSYBOX=%s PYTHON=%s FORTIO=%s\n' \
  "$NGINX_IMAGE" "$BUSYBOX_IMAGE" "$PYTHON_IMAGE" "$FORTIO_IMAGE"
printf 'Pinned monitoring images: PROMETHEUS=%s NODE_EXPORTER=%s\n' \
  "$PROMETHEUS_IMAGE" "$NODE_EXPORTER_IMAGE"
