#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
require_cluster

TOOL="${1:-}"
CASE_ID="${2:-unknown}"
REPETITION="${3:-1}"
OUT_DIR="${REPO_ROOT}/${RESULTS_DIR}"
mkdir -p "$OUT_DIR"
OUT_FILE="${OUT_DIR}/${TOOL}-logs-${CASE_ID}-rep-${REPETITION}-$(date +%Y%m%dT%H%M%S).log"
case "$TOOL" in
  falco) NS=falco; SELECTOR='app.kubernetes.io/name=falco' ;;
  tetragon) NS=kube-system; SELECTOR='app.kubernetes.io/name=tetragon' ;;
  *) die "Usage: $0 falco|tetragon" ;;
esac
PODS="$(kubectl get pods -n "$NS" -l "$SELECTOR" -o name 2>/dev/null || true)"
if [[ -z "$PODS" ]]; then
  # Label conventions can change between chart versions; fallback to all pods in dedicated namespace.
  if [[ "$TOOL" == falco ]]; then PODS="$(kubectl get pods -n falco -o name)"
  else PODS="$(kubectl get pods -n kube-system -o name | grep tetragon || true)"; fi
fi
[[ -n "$PODS" ]] || die "No ${TOOL} pods found. Check the Helm release and labels."
{
  echo "Captured: $(date -Is)"
  echo "Tool: $TOOL"
  while IFS= read -r pod; do
    [[ -n "$pod" ]] || continue
    echo "===== ${pod} ====="
    kubectl logs -n "$NS" "$pod" --all-containers=true --since=15m --prefix=true 2>&1 || true
  done <<< "$PODS"
} | tee "$OUT_FILE"
log "Runtime logs saved to ${OUT_FILE}"
