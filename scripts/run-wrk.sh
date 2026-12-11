#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
need wrk
URL="${1:-}"
[[ "$URL" == http://* || "$URL" == https://* ]] || die "Usage: $0 http(s)://service-address/ [threads] [connections] [duration]"
THREADS="${2:-4}"
CONNECTIONS="${3:-100}"
DURATION="${4:-60s}"
OUT_DIR="${REPO_ROOT}/${RESULTS_DIR}"
mkdir -p "$OUT_DIR"
OUT_FILE="${OUT_DIR}/wrk-$(date +%Y%m%dT%H%M%S).log"
wrk -t"$THREADS" -c"$CONNECTIONS" -d"$DURATION" "$URL" | tee "$OUT_FILE"
