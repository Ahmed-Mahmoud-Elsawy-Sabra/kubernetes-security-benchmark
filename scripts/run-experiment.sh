#!/usr/bin/env bash
# Official single entry point for the benchmark (protocol §13.1).
#
#   scripts/run-experiment.sh validate
#   scripts/run-experiment.sh plan-block --index 1 --kind pilot --blocks 4 --master-seed <seed>
#   scripts/run-experiment.sh status
#   scripts/run-experiment.sh export --out data/processed
#   scripts/run-experiment.sh analyze --windows data/processed/windows.csv --out data/processed/analysis
#
# Execution subcommands (run-block, run-sweep-block, run-pilot, run-confirmatory)
# use the Phase 2.2 state-machine runner and cluster backend; they need kubectl,
# helm and ssh access to the testbed and exit with code 3 without touching
# anything when the cluster or a runtime service is unavailable. Confirmatory
# commands require the frozen pre-registration marker in
# data/metadata/experiment-manifest.json.
#
# calibrate-qps (QPS ladder on the calibrated case) and parity-test (tagged
# validity probes on a runtime case) are single-case Phase 2.5 sessions; they
# also need the cluster and write under data/raw/calibration and data/raw/parity.
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

# A usable interpreter is Python >= 3.12 with PyYAML. The probe executes the
# candidate instead of only checking PATH, because on Windows the
# Microsoft Store "python3" alias stub exists on PATH but is not an interpreter.
is_usable_python() {
  local candidate="$1"
  command -v "${candidate}" >/dev/null 2>&1 || return 1
  "${candidate}" -c 'import sys, yaml; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)' >/dev/null 2>&1
}

if [[ -n "${PYTHON_BIN:-}" ]]; then
  if ! is_usable_python "${PYTHON_BIN}"; then
    echo "error: PYTHON_BIN=${PYTHON_BIN} is not a usable Python >= 3.12 with PyYAML" >&2
    exit 127
  fi
else
  for candidate in python3 python; do
    if is_usable_python "${candidate}"; then
      PYTHON_BIN="${candidate}"
      break
    fi
  done
fi
if [[ -z "${PYTHON_BIN:-}" ]]; then
  echo "error: no usable Python >= 3.12 with PyYAML found; set PYTHON_BIN" >&2
  exit 127
fi

exec "${PYTHON_BIN}" -m bench "$@"
