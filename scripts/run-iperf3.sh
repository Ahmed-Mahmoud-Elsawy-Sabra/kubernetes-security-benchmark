#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
need iperf3
SERVER="${1:-}"
[[ -n "$SERVER" ]] || die "Usage: $0 SERVER_IP [duration_seconds]"
DURATION="${2:-60}"
OUT_DIR="${REPO_ROOT}/${RESULTS_DIR}"
mkdir -p "$OUT_DIR"
OUT_FILE="${OUT_DIR}/iperf3-$(date +%Y%m%dT%H%M%S).json"
iperf3 -c "$SERVER" -t "$DURATION" -J | tee "$OUT_FILE"
