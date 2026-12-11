#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
require_cluster

EXPECT_CROSS_TENANT="${EXPECT_CROSS_TENANT:-blocked}"
CASE_ID="${CASE_ID:-}"
REPETITION="${1:-1}"
[[ "$CASE_ID" =~ ^[A-E]$ ]] || die "Set CASE_ID=A|B|C|D|E in the environment"
[[ "$REPETITION" =~ ^[0-9]+$ ]] || die "Repetition must be an integer"
[[ "$EXPECT_CROSS_TENANT" == "blocked" || "$EXPECT_CROSS_TENANT" == "allowed" ]] || die "EXPECT_CROSS_TENANT must be blocked or allowed"
OUT_DIR="${REPO_ROOT}/${RESULTS_DIR}"
mkdir -p "$OUT_DIR"
OUT_FILE="${OUT_DIR}/network-tests-${CASE_ID}-rep-${REPETITION}-$(date +%Y%m%dT%H%M%S).csv"
echo 'case_id,repetition,timestamp,source_namespace,destination_namespace,expected,result,exit_code,pass' > "$OUT_FILE"
FAILURES=0

check_request() {
  local src="$1" dst="$2" expected="$3" output rc result pass ts
  ts="$(date -Is)"
  set +e
  output="$(kubectl exec -n "$src" pod/test-client -- sh -c "wget -T 4 -qO- http://web.${dst}.svc.cluster.local/" 2>/dev/null)"
  rc=$?
  set -e
  if [[ $rc -eq 0 ]]; then result="allowed"; else result="blocked_or_failed"; fi
  if [[ "$expected" == "allowed" && "$rc" -eq 0 ]]; then pass=true
  elif [[ "$expected" == "blocked" && "$rc" -ne 0 ]]; then pass=true
  else pass=false; fi
  printf '%s,%s,%s,%s,%s,%s,%s,%s,%s\n' "$CASE_ID" "$REPETITION" "$ts" "$src" "$dst" "$expected" "$result" "$rc" "$pass" >> "$OUT_FILE"
  printf '%-10s -> %-10s expected=%-7s actual=%-17s pass=%s\n' "$src" "$dst" "$expected" "$result" "$pass"
  [[ "$pass" == true ]] || FAILURES=$((FAILURES + 1))
  if [[ "$rc" -eq 0 ]]; then printf '  response-bytes=%s\n' "${#output}"; fi
}

for ns in tenant-a tenant-b tenant-c; do
  check_request "$ns" "$ns" allowed
done
check_request tenant-a tenant-b "$EXPECT_CROSS_TENANT"
check_request tenant-b tenant-c "$EXPECT_CROSS_TENANT"
check_request tenant-c tenant-a "$EXPECT_CROSS_TENANT"

log "Network test observations saved to ${OUT_FILE}"
[[ "$FAILURES" -eq 0 ]] || die "${FAILURES} connectivity checks did not match expectations. Check DNS and policy selectors before using these observations."
