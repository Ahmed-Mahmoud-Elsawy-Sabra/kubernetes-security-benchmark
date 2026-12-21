#!/usr/bin/env bash
# G2 connectivity probes (protocol §10 G2). Writes structured evidence and
# exits 0 whenever evidence was produced, even if the observed pattern does
# not match the case; the pure gate evaluator decides pass/fail. A non-zero
# exit means usage error or inability to execute the probes at all.
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

usage() { printf 'Usage: %s --case-id <case_id> --out <json>\n' "$0" >&2; }

CASE_ID=""
OUT_PATH=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --case-id)
      [[ $# -ge 2 ]] || { usage; die "Missing value for --case-id."; }
      CASE_ID="$2"
      shift 2
      ;;
    --out)
      [[ $# -ge 2 ]] || { usage; die "Missing value for --out."; }
      OUT_PATH="$2"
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

[[ -n "$CASE_ID" ]] || { usage; die "--case-id is required."; }
[[ -n "$OUT_PATH" ]] || { usage; die "--out is required."; }
if [[ "$CASE_ID" =~ ^[A-E]$ ]]; then
  die "Legacy letter case IDs are not valid. Valid case IDs: base, np, falco, tetragon, np-falco, np-tetragon."
fi
require_case_id "$CASE_ID"
find_python
require_cluster

NETWORK_POLICY="$(case_network_policy "$CASE_ID")"
BUSYBOX_IMAGE="${BUSYBOX_IMAGE:-busybox:1.36.1}"

# Candidate G2 probe matrix, kept in sync with bench.gates.G2_PROBES and
# G2_DNS_CLIENTS (offline tests assert the correspondence).
PROBES=(
  "in-tenant-fortio-web-w1|in-tenant|tenant-a/fortio-client|tenant-a/web-w1"
  "in-tenant-fortio-web-w2|in-tenant|tenant-a/fortio-client|tenant-a/web-w2"
  "in-tenant-tenant-b-web|in-tenant|tenant-b/test-client|tenant-b/web"
  "in-tenant-tenant-c-web|in-tenant|tenant-c/test-client|tenant-c/web"
  "cross-tenant-b-to-web-w2|cross-tenant|tenant-b/test-client|tenant-a/web-w2"
  "cross-tenant-c-to-web-w2|cross-tenant|tenant-c/test-client|tenant-a/web-w2"
)
DNS_CLIENTS=(
  "tenant-a/fortio-client|web-w1.tenant-a.svc.cluster.local,web-w2.tenant-a.svc.cluster.local"
  "tenant-b/test-client|web.tenant-b.svc.cluster.local"
  "tenant-c/test-client|web.tenant-c.svc.cluster.local"
)

TMP_DIR="$(mktemp -d)"
PROBE_POD=""
cleanup() {
  local status=$?
  if [[ -n "$PROBE_POD" ]]; then
    kubectl delete pod "$PROBE_POD" -n tenant-a --ignore-not-found --wait=false >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR" >/dev/null 2>&1 || true
  trap - EXIT
  exit "$status"
}
trap cleanup EXIT

PROBES_TSV="$TMP_DIR/probes.tsv"
DNS_TSV="$TMP_DIR/dns.tsv"
ENDPOINTS_TSV="$TMP_DIR/endpoints.tsv"
: > "$PROBES_TSV"
: > "$DNS_TSV"
: > "$ENDPOINTS_TSV"

sanitize_field() {
  printf '%s' "${1:-}" | tr '\t\r\n' '   ' | cut -c1-800
}

classify_http_failure() {
  local detail="$1"
  case "$detail" in
    *"connection refused"*) printf 'connection_refused' ;;
    *"bad address"*|*"can't resolve"*|*"cannot resolve"*|*"name or service not known"*|*"temporary failure in name resolution"*|*"nxdomain"*|*"no address associated"*)
      printf 'dns_failure'
      ;;
    *"timed out"*|*"timeout"*) printf 'timeout' ;;
    *"network is unreachable"*|*"host is unreachable"*|*"no route to host"*|*"connection reset"*|*"operation not permitted"*|*"permission denied"*)
      printf 'blocked'
      ;;
    *) printf 'error' ;;
  esac
}

resolve_tenant_pod() {
  local namespace="$1" app="$2" pod
  pod="$(kubectl get pods -n "$namespace" -l "app=${app}" \
    --field-selector=status.phase=Running \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
  [[ -n "$pod" ]] || die "No Running pod found for ${namespace}/${app}."
  printf '%s' "$pod"
}

TENANT_B_POD="$(resolve_tenant_pod tenant-b test-client)"
TENANT_C_POD="$(resolve_tenant_pod tenant-c test-client)"

create_tenant_a_probe_pod() {
  PROBE_POD="fortio-client-probe-$(date +%s)-$$"
  kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ${PROBE_POD}
  namespace: tenant-a
  labels:
    app: fortio-client
    bench-role: g2-probe
spec:
  restartPolicy: Never
  nodeSelector:
    kubernetes.io/hostname: worker-1
  containers:
    - name: probe
      image: ${BUSYBOX_IMAGE}
      command: ["sh", "-c", "sleep 600"]
      resources:
        requests:
          cpu: 10m
          memory: 16Mi
        limits:
          cpu: 100m
          memory: 64Mi
EOF
  kubectl wait --for=condition=Ready "pod/${PROBE_POD}" -n tenant-a --timeout=120s >/dev/null \
    || die "Ephemeral tenant-a/fortio-client probe pod ${PROBE_POD} did not become Ready."
}

source_pod_for() {
  case "$1" in
    tenant-a/fortio-client) printf '%s' "$PROBE_POD" ;;
    tenant-b/test-client) printf '%s' "$TENANT_B_POD" ;;
    tenant-c/test-client) printf '%s' "$TENANT_C_POD" ;;
    *) die "Unknown probe source: $1" ;;
  esac
}

declare -A SERVICE_ENDPOINTS=()
for pair in tenant-a/web-w1 tenant-a/web-w2 tenant-b/web tenant-c/web; do
  namespace="${pair%%/*}"
  service="${pair##*/}"
  addresses="$(kubectl get endpoints "$service" -n "$namespace" \
    -o jsonpath='{.subsets[*].addresses[*].ip}' 2>/dev/null || true)"
  if [[ -n "$addresses" ]]; then
    SERVICE_ENDPOINTS["$pair"]="ready"
  else
    SERVICE_ENDPOINTS["$pair"]="unavailable"
  fi
  printf '%s\t%s\n' "$pair" "${SERVICE_ENDPOINTS[$pair]}" >> "$ENDPOINTS_TSV"
done

create_tenant_a_probe_pod

HTTP_OBSERVED=""
HTTP_REMOTE_RC=""
HTTP_DETAIL=""
run_http_probe() {
  local source_namespace="$1" pod="$2" url="$3" remote_cmd raw exec_rc marker detail lower
  remote_cmd="wget -T 4 -q -O /dev/null '${url}' 2>&1; rc=\$?; printf '\\n__BENCH_WGET_RC__=%s\\n' \"\$rc\""
  set +e
  raw="$(kubectl exec -n "$source_namespace" "$pod" -- sh -c "$remote_cmd" 2>&1)"
  exec_rc=$?
  set -e
  [[ "$exec_rc" -eq 0 ]] || die "kubectl exec failed for ${source_namespace}/${pod} -> ${url} (exit ${exec_rc}): $(sanitize_field "$raw")"
  marker="$(printf '%s\n' "$raw" | sed -n 's/^__BENCH_WGET_RC__=//p' | tail -n 1)"
  [[ "$marker" =~ ^[0-9]+$ ]] || die "Probe command in ${source_namespace}/${pod} did not report an exit code: $(sanitize_field "$raw")"
  detail="$(printf '%s\n' "$raw" | sed '/^__BENCH_WGET_RC__=/d' | tr '\n' ' ' | sed 's/[[:space:]]\+/ /g; s/^ //; s/ $//')"
  HTTP_REMOTE_RC="$marker"
  HTTP_DETAIL="$(sanitize_field "$detail")"
  if [[ "$marker" -eq 0 ]]; then
    HTTP_OBSERVED="allowed"
  else
    lower="$(printf '%s' "$detail" | tr '[:upper:]' '[:lower:]')"
    HTTP_OBSERVED="$(classify_http_failure "$lower")"
  fi
}

for entry in "${PROBES[@]}"; do
  IFS='|' read -r probe_id category source destination <<< "$entry"
  source_namespace="${source%%/*}"
  destination_namespace="${destination%%/*}"
  destination_service="${destination##*/}"
  target="${destination_service}.${destination_namespace}.svc.cluster.local"
  url="http://${target}/"
  pod="$(source_pod_for "$source")"
  endpoint_state="${SERVICE_ENDPOINTS[$destination]:-unavailable}"
  if [[ "$endpoint_state" != "ready" ]]; then
    observed="service_unavailable"
    exit_code=""
    detail="Service ${destination} has no ready endpoints."
  else
    run_http_probe "$source_namespace" "$pod" "$url"
    observed="$HTTP_OBSERVED"
    exit_code="$HTTP_REMOTE_RC"
    detail="$HTTP_DETAIL"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$probe_id" "$category" "$source" "$destination" "$target" "$observed" \
    "$endpoint_state" "$exit_code" "$(sanitize_field "$detail")" >> "$PROBES_TSV"
done

for entry in "${DNS_CLIENTS[@]}"; do
  IFS='|' read -r client targets_csv <<< "$entry"
  source_namespace="${client%%/*}"
  pod="$(source_pod_for "$client")"
  IFS=',' read -r -a targets <<< "$targets_csv"
  resolved=1
  error_message=""
  for target in "${targets[@]}"; do
    remote_cmd="nslookup '${target}' 2>&1; rc=\$?; printf '\\n__BENCH_NSLOOKUP_RC__=%s\\n' \"\$rc\""
    set +e
    raw="$(kubectl exec -n "$source_namespace" "$pod" -- sh -c "$remote_cmd" 2>&1)"
    exec_rc=$?
    set -e
    [[ "$exec_rc" -eq 0 ]] || die "kubectl exec failed for DNS probe ${client} -> ${target} (exit ${exec_rc}): $(sanitize_field "$raw")"
    marker="$(printf '%s\n' "$raw" | sed -n 's/^__BENCH_NSLOOKUP_RC__=//p' | tail -n 1)"
    [[ "$marker" =~ ^[0-9]+$ ]] || die "DNS probe ${client} -> ${target} did not report an exit code: $(sanitize_field "$raw")"
    detail="$(printf '%s\n' "$raw" | sed '/^__BENCH_NSLOOKUP_RC__=/d' | tr '\n' ' ' | sed 's/[[:space:]]\+/ /g; s/^ //; s/ $//')"
    lower="$(printf '%s' "$detail" | tr '[:upper:]' '[:lower:]')"
    if [[ "$marker" -ne 0 ]] \
      || [[ "$lower" != *"name:"* ]] \
      || [[ "$lower" == *"can't resolve"* ]] \
      || [[ "$lower" == *"can't find"* ]] \
      || [[ "$lower" == *"nxdomain"* ]] \
      || [[ "$lower" == *"timed out"* ]] \
      || [[ "$lower" == *"no servers"* ]] \
      || [[ "$lower" == *"server failed"* ]]; then
      resolved=0
      error_message="${target}: $(sanitize_field "$detail")"
      break
    fi
  done
  printf '%s\t%s\t%s\t%s\n' \
    "$client" "$resolved" "$(sanitize_field "$error_message")" "$targets_csv" >> "$DNS_TSV"
done

PYTHONPATH="${REPO_ROOT}${PYTHONPATH:+:${PYTHONPATH}}" \
  "$PYTHON_BIN" - "$OUT_PATH" "$CASE_ID" "$NETWORK_POLICY" "$PROBES_TSV" "$DNS_TSV" "$ENDPOINTS_TSV" <<'PY'
import json
import os
import sys
import time

out_path, case_id, network_policy, probes_tsv, dns_tsv, endpoints_tsv = sys.argv[1:7]

probes = []
with open(probes_tsv, "r", encoding="utf-8") as handle:
    for line in handle:
        line = line.rstrip("\n")
        if not line:
            continue
        parts = line.split("\t")
        while len(parts) < 9:
            parts.append("")
        probe_id, category, source, destination, target, observed, endpoint_state, exit_code, detail = parts[:9]
        probes.append(
            {
                "id": probe_id,
                "category": category,
                "src": source,
                "dst": destination,
                "target": target,
                "observed": observed,
                "endpoints": endpoint_state,
                "exit_code": int(exit_code) if exit_code.strip().isdigit() else None,
                "detail": detail,
            }
        )

dns = {}
with open(dns_tsv, "r", encoding="utf-8") as handle:
    for line in handle:
        line = line.rstrip("\n")
        if not line:
            continue
        parts = line.split("\t")
        while len(parts) < 4:
            parts.append("")
        client, resolved, error, targets = parts[:4]
        dns[client] = {
            "resolved": resolved == "1",
            "error": error or None,
            "targets": [target for target in targets.split(",") if target],
        }

service_endpoints = {}
with open(endpoints_tsv, "r", encoding="utf-8") as handle:
    for line in handle:
        line = line.rstrip("\n")
        if not line:
            continue
        key, state = line.split("\t")[:2]
        service_endpoints[key] = state

payload = {
    "case_id": case_id,
    "network_policy": network_policy,
    "captured_at_ns": time.time_ns(),
    "service_endpoints": service_endpoints,
    "probes": probes,
    "dns": dns,
}

absolute_out = os.path.abspath(out_path)
os.makedirs(os.path.dirname(absolute_out), exist_ok=True)
tmp_out = absolute_out + ".tmp"
with open(tmp_out, "w", encoding="utf-8", newline="\n") as handle:
    json.dump(payload, handle, indent=2, sort_keys=True)
    handle.write("\n")
os.replace(tmp_out, absolute_out)
print(json.dumps({"probes": len(probes), "dns_clients": len(dns)}))
PY

log "G2 evidence written to ${OUT_PATH} (case ${CASE_ID}, network_policy=${NETWORK_POLICY})."
