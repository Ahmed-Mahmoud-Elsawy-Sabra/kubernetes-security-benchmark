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
: "${CALICO_VERSION:=v3.33.1}"
: "${FALCO_CHART_VERSION:=9.2.2}"
: "${TETRAGON_CHART_VERSION:=1.8.0}"
: "${RESULTS_DIR:=results}"

log() { printf '[%s] %s\n' "$(date -Is)" "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"; }
require_cluster() { need kubectl; kubectl cluster-info >/dev/null 2>&1 || die "kubectl cannot reach a Kubernetes cluster"; }
