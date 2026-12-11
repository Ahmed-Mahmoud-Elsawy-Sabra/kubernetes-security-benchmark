#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
require_cluster

CASE_ID="${1:-}"
REPETITION="${2:-}"
[[ "$CASE_ID" =~ ^[A-E]$ ]] || die "Usage: $0 A|B|C|D|E REPETITION"
[[ "$REPETITION" =~ ^[0-9]+$ ]] || die "REPETITION must be an integer"
TS="$(date +%Y%m%dT%H%M%S)"
OUT_DIR="${REPO_ROOT}/${RESULTS_DIR}/${CASE_ID}/run-${REPETITION}-${TS}"
mkdir -p "$OUT_DIR"

{
  echo "case_id=${CASE_ID}"
  echo "repetition=${REPETITION}"
  echo "captured_at=$(date -Is)"
  echo "hostname=$(hostname)"
  echo "kernel=$(uname -r)"
  echo "os=$(uname -a)"
  echo "kubectl_client=$(kubectl version --client -o yaml 2>&1 | tr '\n' ' ')"
  echo "kubectl_server=$(kubectl version -o json 2>/dev/null | tr '\n' ' ' || true)"
  echo "helm=$(helm version --short 2>/dev/null || true)"
} > "${OUT_DIR}/metadata.txt"

kubectl get nodes -o wide > "${OUT_DIR}/nodes.txt"
kubectl get pods -A -o wide > "${OUT_DIR}/pods.txt"
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{range .status.containerStatuses[*]}{.name}{"="}{.imageID}{";"}{end}{"\n"}{end}' > "${OUT_DIR}/image-ids.tsv" 2>/dev/null || true
kubectl get networkpolicy -A -o yaml > "${OUT_DIR}/networkpolicies.yaml"
helm list -A > "${OUT_DIR}/helm-releases.txt" 2>&1 || true
kubectl top nodes > "${OUT_DIR}/nodes-top.txt" 2>&1 || true
kubectl top pods -A --containers > "${OUT_DIR}/pods-top.txt" 2>&1 || true
kubectl get events -A --sort-by=.lastTimestamp > "${OUT_DIR}/events.txt" 2>&1 || true

for node in $(kubectl get nodes -o name | sed 's#node/##'); do
  kubectl get node "$node" -o yaml > "${OUT_DIR}/node-${node}.yaml"
done

log "Snapshot saved to ${OUT_DIR}"
