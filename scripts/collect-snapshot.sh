#!/usr/bin/env bash
# Per-run snapshot inventory (protocol §11.4). Extends the legacy snapshot
# script: placement fields, endpoints, Helm values/manifests, chrony offsets,
# CPU governor/turbo/mitigations, pod MTU, versions and metadata.
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

usage() { printf 'Usage: %s --out <dir> --run-id <id> --case-id <case_id>\n' "$0" >&2; }

OUT_DIR=""
RUN_ID=""
CASE_ID=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      [[ $# -ge 2 ]] || { usage; die "Missing value for --out."; }
      OUT_DIR="$2"
      shift 2
      ;;
    --run-id)
      [[ $# -ge 2 ]] || { usage; die "Missing value for --run-id."; }
      RUN_ID="$2"
      shift 2
      ;;
    --case-id)
      [[ $# -ge 2 ]] || { usage; die "Missing value for --case-id."; }
      CASE_ID="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage
      die "Unknown argument: $1"
      ;;
  esac
done

[[ -n "$OUT_DIR" ]] || { usage; die "--out is required."; }
[[ -n "$RUN_ID" ]] || { usage; die "--run-id is required."; }
[[ -n "$CASE_ID" ]] || { usage; die "--case-id is required."; }
if [[ "$CASE_ID" =~ ^[A-E]$ ]]; then
  die "Legacy letter case IDs are not valid. Valid case IDs: base, np, falco, tetragon, np-falco, np-tetragon."
fi
require_case_id "$CASE_ID"
find_python
require_cluster
need helm

mkdir -p "$OUT_DIR" "$OUT_DIR/helm"
TMP_DIR="$(mktemp -d)"
cleanup() {
  local status=$?
  rm -rf "$TMP_DIR" >/dev/null 2>&1 || true
  trap - EXIT
  exit "$status"
}
trap cleanup EXIT

CAPTURED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
CAPTURED_AT_NS="$("$PYTHON_BIN" -c 'import time; print(time.time_ns())')"

collect_text() {
  local description="$1" out_file="$2"
  shift 2
  if ! kubectl "$@" > "$out_file" 2> "$TMP_DIR/error.txt"; then
    die "Failed to collect ${description}: $(tr '\n' ' ' < "$TMP_DIR/error.txt")"
  fi
}

collect_text "nodes" "$OUT_DIR/nodes.json" get nodes -o json
collect_text "pods" "$OUT_DIR/pods.json" get pods -A -o json
collect_text "deployments" "$OUT_DIR/deployments.json" get deployments -A -o json
collect_text "endpoints" "$OUT_DIR/endpoints.json" get endpoints -A -o json
collect_text "networkpolicies" "$OUT_DIR/networkpolicies.yaml" get networkpolicy -A -o yaml

if ! helm list -A -o json > "$OUT_DIR/helm-releases.json" 2> "$TMP_DIR/helm-list.err"; then
  die "Failed to collect helm releases: $(tr '\n' ' ' < "$TMP_DIR/helm-list.err")"
fi
helm list -A > "$OUT_DIR/helm-releases.txt" 2>&1 || true
: > "$OUT_DIR/helm/errors.txt"

"$PYTHON_BIN" - "$OUT_DIR/helm-releases.json" > "$TMP_DIR/releases.tsv" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    releases = json.load(handle)
for item in releases or []:
    if isinstance(item, dict) and item.get("name"):
        print(f"{item.get('namespace', '')}\t{item['name']}")
PY

while IFS=$'\t' read -r release_namespace release_name; do
  [[ -n "$release_name" ]] || continue
  safe_namespace="$(printf '%s' "$release_namespace" | tr -c 'A-Za-z0-9_.-' '_')"
  safe_name="$(printf '%s' "$release_name" | tr -c 'A-Za-z0-9_.-' '_')"
  values_file="$OUT_DIR/helm/${safe_namespace}_${safe_name}-values.yaml"
  manifest_file="$OUT_DIR/helm/${safe_namespace}_${safe_name}-manifest.yaml"
  if ! helm get values "$release_name" -n "$release_namespace" -o yaml > "$values_file" 2> "$TMP_DIR/helm-values.err"; then
    rm -f "$values_file"
    printf 'helm get values %s -n %s failed: %s\n' "$release_name" "$release_namespace" \
      "$(tr '\n' ' ' < "$TMP_DIR/helm-values.err")" >> "$OUT_DIR/helm/errors.txt"
  fi
  if ! helm get manifest "$release_name" -n "$release_namespace" > "$manifest_file" 2> "$TMP_DIR/helm-manifest.err"; then
    rm -f "$manifest_file"
    printf 'helm get manifest %s -n %s failed: %s\n' "$release_name" "$release_namespace" \
      "$(tr '\n' ' ' < "$TMP_DIR/helm-manifest.err")" >> "$OUT_DIR/helm/errors.txt"
  fi
done < "$TMP_DIR/releases.tsv"

if ! "$PYTHON_BIN" - "$OUT_DIR/pods.json" "$OUT_DIR/placement.tsv" "$OUT_DIR/placement.json" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    document = json.load(handle)

rows = []
for item in document.get("items") or []:
    if not isinstance(item, dict):
        continue
    metadata = item.get("metadata") or {}
    spec = item.get("spec") or {}
    status = item.get("status") or {}
    namespace = metadata.get("namespace") or ""
    pod_name = metadata.get("name") or ""
    labels = metadata.get("labels") or {}
    phase = status.get("phase") or ""
    node_name = spec.get("nodeName") or ""
    pod_ip = status.get("podIP") or ""
    pod_start = status.get("startTime") or ""
    container_statuses = {
        entry.get("name"): entry
        for entry in status.get("containerStatuses") or []
        if isinstance(entry, dict) and entry.get("name")
    }
    for container in spec.get("containers") or []:
        if not isinstance(container, dict):
            continue
        container_name = container.get("name") or ""
        container_status = container_statuses.get(container_name) or {}
        running = ((container_status.get("state") or {}).get("running") or {})
        rows.append(
            {
                "namespace": namespace,
                "pod": pod_name,
                "app": labels.get("app", ""),
                "phase": phase,
                "container": container_name,
                "image": container.get("image", ""),
                "nodeName": node_name,
                "podIP": pod_ip,
                "imageID": container_status.get("imageID") or "",
                "containerID": container_status.get("containerID") or "",
                "startTime": running.get("startedAt") or pod_start,
                "restartCount": int(container_status.get("restartCount") or 0),
            }
        )

rows.sort(key=lambda row: (row["namespace"], row["pod"], row["container"]))
with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as handle:
    header = [
        "namespace",
        "pod",
        "app",
        "phase",
        "container",
        "image",
        "nodeName",
        "podIP",
        "imageID",
        "containerID",
        "startTime",
        "restartCount",
    ]
    handle.write("\t".join(header) + "\n")
    for row in rows:
        handle.write("\t".join(str(row[key]) for key in header) + "\n")
with open(sys.argv[3], "w", encoding="utf-8", newline="\n") as handle:
    json.dump(rows, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
then
  die "Failed to build placement inventory from pods.json."
fi

NODES="$(kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | sed '/^$/d' | sort)"
[[ -n "$NODES" ]] || die "kubectl returned no nodes; cannot collect node-level snapshot data."

mkdir -p "$TMP_DIR/chrony" "$TMP_DIR/cpu"
collect_remote() {
  local node="$1" kind="$2" command="$3" status
  local target_dir="$TMP_DIR/cpu/$node"
  mkdir -p "$target_dir"
  if command -v ssh >/dev/null 2>&1; then
    set +e
    ssh_node "$node" "$command" > "$target_dir/${kind}.out" 2> "$target_dir/${kind}.err"
    status=$?
    set -e
  else
    : > "$target_dir/${kind}.out"
    printf 'ssh command not available\n' > "$target_dir/${kind}.err"
    status=127
  fi
  printf '%s\n' "$status" > "$target_dir/${kind}.status"
}

while IFS= read -r node; do
  [[ -n "$node" ]] || continue
  if command -v ssh >/dev/null 2>&1; then
    set +e
    ssh_node "$node" chronyc tracking > "$TMP_DIR/chrony/$node.out" 2> "$TMP_DIR/chrony/$node.err"
    status=$?
    set -e
  else
    : > "$TMP_DIR/chrony/$node.out"
    printf 'ssh command not available\n' > "$TMP_DIR/chrony/$node.err"
    status=127
  fi
  printf '%s\n' "$status" > "$TMP_DIR/chrony/$node.status"
  collect_remote "$node" governor 'cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor 2>/dev/null | sort -u'
  collect_remote "$node" turbo 'cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null || cat /sys/devices/system/cpu/cpufreq/boost 2>/dev/null || true'
  collect_remote "$node" mitigations 'grep . /sys/devices/system/cpu/vulnerabilities/* 2>/dev/null | sort || true'
done <<< "$NODES"

if ! PYTHONPATH="${REPO_ROOT}${PYTHONPATH:+:${PYTHONPATH}}" "$PYTHON_BIN" \
  - "$TMP_DIR/chrony" "$TMP_DIR/cpu" "$OUT_DIR/chrony.json" "$OUT_DIR/cpu.json" <<'PY'
import json
import os
import sys
from pathlib import Path

from bench.cluster import ChronyParseError, parse_chrony_tracking

chrony_dir = Path(sys.argv[1])
cpu_dir = Path(sys.argv[2])
chrony_out = Path(sys.argv[3])
cpu_out = Path(sys.argv[4])

chrony_nodes = {}
for status_path in sorted(chrony_dir.glob("*.status")):
    node = status_path.name[: -len(".status")]
    status = int(status_path.read_text(encoding="utf-8").strip() or "1")
    raw_path = chrony_dir / f"{node}.out"
    error_path = chrony_dir / f"{node}.err"
    raw = raw_path.read_text(encoding="utf-8", errors="replace") if raw_path.exists() else ""
    error = error_path.read_text(encoding="utf-8", errors="replace").strip() if error_path.exists() else ""
    record = {"source": "ssh <node> chronyc tracking", "raw": raw}
    if status == 0:
        try:
            record["offset_ms"] = parse_chrony_tracking(raw)
        except ChronyParseError as exc:
            record["error"] = str(exc)
    else:
        record["error"] = error or f"ssh exited with status {status}"
    chrony_nodes[node] = record
chrony_out.write_text(
    json.dumps({"nodes": chrony_nodes}, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)

cpu_nodes = {}
for node_dir in sorted(path for path in cpu_dir.iterdir() if path.is_dir()):
    record = {}
    for kind in ("governor", "turbo", "mitigations"):
        status_path = node_dir / f"{kind}.status"
        out_path = node_dir / f"{kind}.out"
        err_path = node_dir / f"{kind}.err"
        status = int(status_path.read_text(encoding="utf-8").strip() or "1") if status_path.exists() else 1
        output = out_path.read_text(encoding="utf-8", errors="replace").strip() if out_path.exists() else ""
        error = err_path.read_text(encoding="utf-8", errors="replace").strip() if err_path.exists() else ""
        record[kind] = {
            "status": "ok" if status == 0 else "error",
            "output": output,
            "error": None if status == 0 else (error or f"ssh exited with status {status}"),
        }
    cpu_nodes[node_dir.name] = record
cpu_out.write_text(
    json.dumps({"nodes": cpu_nodes}, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
PY
then
  die "Failed to build chrony/CPU snapshot files."
fi

PLACEMENTS=(
  "tenant-a/web-w1"
  "tenant-a/web-w2"
  "tenant-a/probe-generator"
  "tenant-b/web"
  "tenant-b/test-client"
  "tenant-c/web"
  "tenant-c/test-client"
)
mkdir -p "$TMP_DIR/mtu"
for placement in "${PLACEMENTS[@]}"; do
  namespace="${placement%%/*}"
  app="${placement##*/}"
  safe_key="${namespace}_${app}"
  pod="$(kubectl get pods -n "$namespace" -l "app=${app}" \
    --field-selector=status.phase=Running \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
  printf '%s\n' "$pod" > "$TMP_DIR/mtu/${safe_key}.pod"
  if [[ -z "$pod" ]]; then
    : > "$TMP_DIR/mtu/${safe_key}.out"
    printf 'no Running pod for %s\n' "$placement" > "$TMP_DIR/mtu/${safe_key}.err"
    printf '1\n' > "$TMP_DIR/mtu/${safe_key}.status"
    continue
  fi
  set +e
  kubectl exec -n "$namespace" "$pod" -- cat /sys/class/net/eth0/mtu \
    > "$TMP_DIR/mtu/${safe_key}.out" 2> "$TMP_DIR/mtu/${safe_key}.err"
  status=$?
  set -e
  printf '%s\n' "$status" > "$TMP_DIR/mtu/${safe_key}.status"
done

if ! "$PYTHON_BIN" - "$TMP_DIR/mtu" "$OUT_DIR/mtu.json" <<'PY'
import json
import sys
from pathlib import Path

mtu_dir = Path(sys.argv[1])
placements = {}
for status_path in sorted(mtu_dir.glob("*.status")):
    key = status_path.name[: -len(".status")]
    namespace, app = key.split("_", 1)
    status = int(status_path.read_text(encoding="utf-8").strip() or "1")
    out_path = mtu_dir / f"{key}.out"
    err_path = mtu_dir / f"{key}.err"
    pod_path = mtu_dir / f"{key}.pod"
    output = out_path.read_text(encoding="utf-8", errors="replace").strip() if out_path.exists() else ""
    error = err_path.read_text(encoding="utf-8", errors="replace").strip() if err_path.exists() else ""
    pod = pod_path.read_text(encoding="utf-8", errors="replace").strip() if pod_path.exists() else ""
    record = {
        "namespace": namespace,
        "app": app,
        "pod": pod or None,
        "mtu": int(output) if status == 0 and output.isdigit() else None,
    }
    if status != 0:
        record["error"] = error or f"kubectl exec exited with status {status}"
    placements[f"{namespace}/{app}"] = record
Path(sys.argv[2]).write_text(
    json.dumps({"placements": placements}, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
PY
then
  die "Failed to build pod MTU snapshot file."
fi

kubectl top nodes > "$OUT_DIR/nodes-top.txt" 2>&1 || true
kubectl top pods -A --containers > "$OUT_DIR/pods-top.txt" 2>&1 || true
kubectl get events -A --sort-by=.lastTimestamp > "$OUT_DIR/events.txt" 2>&1 || true

while IFS= read -r node; do
  [[ -n "$node" ]] || continue
  kubectl get node "$node" -o yaml > "$OUT_DIR/node-${node}.yaml" 2>/dev/null || true
done <<< "$NODES"

bash "${SCRIPT_DIR}/print-versions.sh" > "$OUT_DIR/print-versions.txt" 2>&1 || true

HOST_VALUE="$(hostname 2>/dev/null || uname -n)"
KERNEL_VALUE="$(uname -r)"
OS_VALUE="$(uname -a)"
GIT_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)"
GIT_DIRTY="false"
if [[ -n "$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null || true)" ]]; then
  GIT_DIRTY="true"
fi
KUBECTL_CLIENT="$(kubectl version --client -o json 2>/dev/null || kubectl version --client 2>/dev/null || true)"
KUBECTL_SERVER="$(kubectl version -o json 2>/dev/null || true)"
HELM_VERSION="$(helm version --short 2>/dev/null || true)"

if ! PYTHONPATH="${REPO_ROOT}${PYTHONPATH:+:${PYTHONPATH}}" "$PYTHON_BIN" - \
  "$OUT_DIR/metadata.json" "$RUN_ID" "$CASE_ID" "$CAPTURED_AT" "$CAPTURED_AT_NS" \
  "$HOST_VALUE" "$KERNEL_VALUE" "$OS_VALUE" "$GIT_COMMIT" "$GIT_DIRTY" \
  "$KUBECTL_CLIENT" "$KUBECTL_SERVER" "$HELM_VERSION" "$OUT_DIR" <<'PY'
import json
import os
import sys
import time

import bench

(
    out_path,
    run_id,
    case_id,
    captured_at,
    captured_at_ns,
    host,
    kernel,
    os_name,
    git_commit,
    git_dirty,
    kubectl_client,
    kubectl_server,
    helm_version,
    out_dir,
) = sys.argv[1:15]

payload = {
    "run_id": run_id,
    "case_id": case_id,
    "captured_at": captured_at,
    "captured_at_ns": int(captured_at_ns),
    "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "finished_at_ns": time.time_ns(),
    "host": host,
    "kernel": kernel,
    "os": os_name,
    "git_commit": git_commit.strip() or None,
    "git_dirty": git_dirty == "true",
    "orchestrator_version": bench.__version__,
    "kubectl_client": kubectl_client,
    "kubectl_server": kubectl_server,
    "helm_version": helm_version,
    "snapshot_files": sorted(
        name
        for name in os.listdir(out_dir)
        if os.path.isfile(os.path.join(out_dir, name))
    ),
}
with open(out_path, "w", encoding="utf-8", newline="\n") as handle:
    json.dump(payload, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
then
  die "Failed to write snapshot metadata.json."
fi

log "Snapshot written to ${OUT_DIR} (run_id=${RUN_ID}, case=${CASE_ID})."
