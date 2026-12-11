#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
require_cluster

CASE_ID="${1:-}"
REPETITION="${2:-1}"
[[ "$CASE_ID" =~ ^[A-E]$ ]] || die "Usage: $0 A|B|C|D|E [repetition]"
OUT_DIR="${REPO_ROOT}/${RESULTS_DIR}"
mkdir -p "$OUT_DIR"
OUT_FILE="${OUT_DIR}/runtime-probe-${CASE_ID}-rep-${REPETITION}-$(date +%Y%m%dT%H%M%S).log"
kubectl rollout status deployment/runtime-tester -n tenant-a --timeout=2m
{
  echo "case_id=${CASE_ID}"
  echo "repetition=${REPETITION}"
  echo "started_at=$(date -Is)"
  log "Executing a benign Python runtime probe in tenant-a/runtime-tester."
  kubectl exec -n tenant-a deployment/runtime-tester -- python -c 'print("RESEARCH_RUNTIME_PROBE")'
  echo "finished_at=$(date -Is)"
} | tee "$OUT_FILE"
log "Probe completed. Capture Falco/Tetragon logs immediately."
