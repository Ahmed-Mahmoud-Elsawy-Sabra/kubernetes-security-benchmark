#!/usr/bin/env bash
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${REPO_ROOT}/.env"
if [[ -f "$ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$ENV_FILE"
fi

: "${POD_CIDR:=10.244.0.0/16}"
: "${CONTAINERD_SOCKET:=unix:///run/containerd/containerd.sock}"
: "${CILIUM_VERSION:=1.20.5}"
: "${FALCO_CHART_VERSION:=9.2.2}"
: "${TETRAGON_CHART_VERSION:=1.8.0}"
: "${DATA_DIR:=data}"

# Pinned workload images (keep identical across cases and studies).
: "${NGINX_IMAGE:=nginx:1.27.5-alpine}"
: "${BUSYBOX_IMAGE:=busybox:1.36.1}"
: "${PYTHON_IMAGE:=python:3.13-slim}"
: "${FORTIO_IMAGE:=fortio/fortio:1.77.0}"

# Pinned monitoring stack images (keep identical across cases and studies).
: "${PROMETHEUS_IMAGE:=prom/prometheus:v3.5.0}"
: "${NODE_EXPORTER_IMAGE:=prom/node-exporter:v1.9.1}"

: "${PYTHON_BIN:=}"

log() { printf '[%s] %s\n' "$(date -Is)" "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"; }
require_cluster() {
  need kubectl
  kubectl cluster-info >/dev/null 2>&1 || die "kubectl cannot reach a Kubernetes cluster"
}

# ---------------------------------------------------------------------------
# Case model (must match experiments/matrix.yaml; verified by offline tests)
# ---------------------------------------------------------------------------
require_case_id() {
  local case_id="${1:-}"
  if [[ "$case_id" =~ ^[A-E]$ ]]; then
    die "Legacy letter case IDs are not valid. Valid case IDs: base, np, falco, tetragon, np-falco, np-tetragon."
  fi
  case "$case_id" in
    base|np|falco|tetragon|np-falco|np-tetragon) ;;
    *)
      die "Unknown case ID '${case_id}'. Valid case IDs: base, np, falco, tetragon, np-falco, np-tetragon."
      ;;
  esac
}

case_network_policy() {
  case "${1:-}" in
    base|falco|tetragon) printf 'off\n' ;;
    np|np-falco|np-tetragon) printf 'on\n' ;;
    *) die "Unknown case ID '${1:-}'." ;;
  esac
}

case_runtime() {
  case "${1:-}" in
    base|np) printf 'none\n' ;;
    falco|np-falco) printf 'falco\n' ;;
    tetragon|np-tetragon) printf 'tetragon\n' ;;
    *) die "Unknown case ID '${1:-}'." ;;
  esac
}

# ---------------------------------------------------------------------------
# Python helper (for JSON generation and timestamp parsing in shell scripts)
# ---------------------------------------------------------------------------
find_python() {
  if [[ -n "${PYTHON_BIN:-}" ]]; then
    if command -v "$PYTHON_BIN" >/dev/null 2>&1 || [[ -x "$PYTHON_BIN" ]]; then
      return 0
    fi
    die "PYTHON_BIN is not executable: ${PYTHON_BIN}"
  fi
  local candidate
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
      PYTHON_BIN="$candidate"
      return 0
    fi
  done
  die "Required command not found: python3 (or python)"
}

# Print a string escaped for embedding inside a JSON string (without quotes).
json_escape() {
  find_python
  "$PYTHON_BIN" -c 'import json, sys; sys.stdout.write(json.dumps(sys.argv[1])[1:-1])' "${1:-}"
}

# Convert RFC3339 or integer-epoch-nanoseconds to integer epoch nanoseconds.
to_epoch_ns() {
  local value="${1:-}"
  find_python
  PYTHONPATH="${REPO_ROOT}${PYTHONPATH:+:${PYTHONPATH}}" \
    "$PYTHON_BIN" - "$value" <<'PY'
import sys

from bench.detections import parse_timestamp_ns

print(parse_timestamp_ns(sys.argv[1]))
PY
}

# ---------------------------------------------------------------------------
# Cluster/CNI/runtime detection helpers
# ---------------------------------------------------------------------------
has_cilium() {
  kubectl get daemonset cilium -n kube-system >/dev/null 2>&1
}

has_calico() {
  kubectl get daemonset calico-node -n calico-system >/dev/null 2>&1 && return 0
  kubectl get namespace calico-system >/dev/null 2>&1 && return 0
  kubectl get namespace tigera-operator >/dev/null 2>&1 && return 0
  kubectl get daemonset calico-node -n kube-system >/dev/null 2>&1 && return 0
  return 1
}

require_cilium() {
  has_cilium || die "Cilium DaemonSet was not found in kube-system; this study uses Cilium in every case."
  if has_calico; then
    die "Calico resources detected; Calico is out of scope for this design. Rebuild a clean Cilium-only cluster."
  fi
}

has_helm_release() {
  local name="$1" namespace="$2"
  helm status "$name" -n "$namespace" >/dev/null 2>&1
}

has_falco() {
  kubectl get daemonset falco -n falco >/dev/null 2>&1 && return 0
  has_helm_release falco falco
}

has_tetragon() {
  kubectl get daemonset tetragon -n kube-system >/dev/null 2>&1 && return 0
  has_helm_release tetragon kube-system
}

tracing_policy_crd_present() {
  kubectl get crd tracingpolicies.cilium.io >/dev/null 2>&1
}

# Delete every Tetragon TracingPolicy when the CRD is installed.
clear_tracing_policies() {
  tracing_policy_crd_present || return 0
  local policy
  while IFS= read -r policy; do
    [[ -n "$policy" ]] || continue
    kubectl delete tracingpolicies.cilium.io "$policy" --ignore-not-found >/dev/null
    log "Deleted Tetragon TracingPolicy ${policy}."
  done < <(kubectl get tracingpolicies.cilium.io \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null || true)
}

# ---------------------------------------------------------------------------
# Node SSH and chrony helpers
# ---------------------------------------------------------------------------
ssh_node() {
  local node="$1"
  shift
  local target="$node"
  if [[ -n "${CHRONY_SSH_USER:-}" ]]; then
    target="${CHRONY_SSH_USER}@${node}"
  fi
  ssh -o BatchMode=yes -o ConnectTimeout=5 "$target" "$@"
}

chrony_tracking() {
  ssh_node "$1" chronyc tracking
}

# Parse raw `chronyc tracking` text to the System time offset in ms
# (positive = local clock fast of NTP). Mirrors bench.cluster.parse_chrony_tracking.
chrony_offset_from_output() {
  local output="${1:-}"
  find_python
  "$PYTHON_BIN" -c '
import re
import sys

text = sys.argv[1]
match = re.search(
    r"System\s+time\s*:\s*([0-9]+(?:\.[0-9]+)?)\s+seconds\s+(fast|slow)\s+of\s+NTP",
    text,
    re.IGNORECASE,
)
if match is None:
    sys.exit(1)
offset_ms = float(match.group(1)) * 1000.0
if match.group(2).lower() != "fast":
    offset_ms = -offset_ms
print(offset_ms)
' "$output"
}

chrony_offset_ms() {
  local node="$1" output
  output="$(chrony_tracking "$node" 2>/dev/null)" || return 1
  chrony_offset_from_output "$output"
}
