#!/usr/bin/env bash
# Collect Falco/Tetragon JSON output after a window closes, restricted to an
# explicit time interval. Output is pure JSONL; non-JSON lines, out-of-window
# records, and supporting operator pods are excluded.
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"

usage() {
  printf 'Usage: %s --tool falco|tetragon --out <file> --since-time <RFC3339|epoch-ns> --until-time <RFC3339|epoch-ns> [--meta <file>]\n' "$0" >&2
}

TOOL=""
OUT_FILE=""
SINCE_TIME=""
UNTIL_TIME=""
META_FILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --tool)
      [[ $# -ge 2 ]] || { usage; die "Missing value for --tool."; }
      TOOL="$2"
      shift 2
      ;;
    --out)
      [[ $# -ge 2 ]] || { usage; die "Missing value for --out."; }
      OUT_FILE="$2"
      shift 2
      ;;
    --since-time)
      [[ $# -ge 2 ]] || { usage; die "Missing value for --since-time."; }
      SINCE_TIME="$2"
      shift 2
      ;;
    --until-time)
      [[ $# -ge 2 ]] || { usage; die "Missing value for --until-time."; }
      UNTIL_TIME="$2"
      shift 2
      ;;
    --meta)
      [[ $# -ge 2 ]] || { usage; die "Missing value for --meta."; }
      META_FILE="$2"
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

case "$TOOL" in
  falco|tetragon) ;;
  *) usage; die "--tool must be 'falco' or 'tetragon'." ;;
esac
[[ -n "$OUT_FILE" ]] || { usage; die "--out is required."; }
[[ -n "$SINCE_TIME" ]] || { usage; die "--since-time is required."; }
[[ -n "$UNTIL_TIME" ]] || { usage; die "--until-time is required."; }

find_python
require_cluster

if ! SINCE_NS="$(to_epoch_ns "$SINCE_TIME" 2>/dev/null)"; then
  die "Invalid --since-time (expected RFC3339 or integer epoch nanoseconds): ${SINCE_TIME}"
fi
if ! UNTIL_NS="$(to_epoch_ns "$UNTIL_TIME" 2>/dev/null)"; then
  die "Invalid --until-time (expected RFC3339 or integer epoch nanoseconds): ${UNTIL_TIME}"
fi
[[ "$SINCE_NS" =~ ^[0-9]+$ && "$UNTIL_NS" =~ ^[0-9]+$ ]] \
  || die "Timestamps must resolve to non-negative epoch nanoseconds."
[[ "$UNTIL_NS" -ge "$SINCE_NS" ]] \
  || die "--until-time must not be earlier than --since-time."

case "$TOOL" in
  falco)
    NAMESPACE="falco"
    SELECTOR="app.kubernetes.io/name=falco"
    ;;
  tetragon)
    NAMESPACE="kube-system"
    SELECTOR="app.kubernetes.io/name=tetragon"
    ;;
esac

TMP_DIR="$(mktemp -d)"
cleanup() {
  local status=$?
  rm -rf "$TMP_DIR" >/dev/null 2>&1 || true
  trap - EXIT
  exit "$status"
}
trap cleanup EXIT

if ! kubectl get pods -n "$NAMESPACE" -l "$SELECTOR" -o json > "$TMP_DIR/pods.json" 2> "$TMP_DIR/pods.err"; then
  die "Cannot list ${TOOL} pods in namespace ${NAMESPACE}: $(tr '\n' ' ' < "$TMP_DIR/pods.err")"
fi

"$PYTHON_BIN" - "$TMP_DIR/pods.json" "$TOOL" > "$TMP_DIR/targets.tsv" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    document = json.load(handle)
tool = sys.argv[2]
operator_prefix = f"{tool}-operator-"
for item in document.get("items") or []:
    if not isinstance(item, dict):
        continue
    metadata = item.get("metadata") or {}
    name = metadata.get("name") or ""
    if not name or name.startswith(operator_prefix):
        continue
    status = item.get("status") or {}
    container_statuses = {
        entry.get("name"): entry
        for entry in status.get("containerStatuses") or []
        if isinstance(entry, dict) and entry.get("name")
    }
    for container in (item.get("spec") or {}).get("containers") or []:
        if not isinstance(container, dict):
            continue
        container_name = container.get("name")
        if not container_name:
            continue
        state = ((container_statuses.get(container_name) or {}).get("state") or {})
        if "running" not in state and "terminated" not in state:
            continue
        print(f"{name}\t{container_name}")
PY

[[ -s "$TMP_DIR/targets.tsv" ]] \
  || die "No running ${TOOL} pods matched selector ${SELECTOR} in namespace ${NAMESPACE} (operator pods excluded)."

SINCE_RFC3339="$("$PYTHON_BIN" - "$SINCE_NS" <<'PY'
import datetime
import sys

nanoseconds = int(sys.argv[1])
seconds = nanoseconds // 1_000_000_000
print(datetime.datetime.fromtimestamp(seconds, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
PY
)"

index=0
while IFS=$'\t' read -r pod container; do
  [[ -n "$pod" ]] || continue
  index=$((index + 1))
  if ! kubectl logs -n "$NAMESPACE" "$pod" -c "$container" \
    --since-time="$SINCE_RFC3339" --tail=-1 > "$TMP_DIR/part-${index}.log" 2> "$TMP_DIR/part-${index}.err"; then
    die "Cannot collect ${TOOL} logs from ${NAMESPACE}/${pod} container ${container}: $(tr '\n' ' ' < "$TMP_DIR/part-${index}.err")"
  fi
done < "$TMP_DIR/targets.tsv"

PYTHONPATH="${REPO_ROOT}${PYTHONPATH:+:${PYTHONPATH}}" \
  "$PYTHON_BIN" - "$TMP_DIR" "$OUT_FILE" "$META_FILE" "$TOOL" "$NAMESPACE" "$SELECTOR" \
  "$SINCE_TIME" "$UNTIL_TIME" "$SINCE_NS" "$UNTIL_NS" "$SINCE_RFC3339" <<'PY'
import glob
import json
import os
import sys
import time

(
    tmp_dir,
    out_file,
    meta_file,
    tool,
    namespace,
    selector,
    since_time,
    until_time,
    since_ns_text,
    until_ns_text,
    kubectl_since_time,
) = sys.argv[1:12]

from bench.detections import parse_falco_line, parse_tetragon_line

since_ns = int(since_ns_text)
until_ns = int(until_ns_text)
parser = parse_falco_line if tool == "falco" else parse_tetragon_line

records = []
skipped = 0
for part_path in sorted(glob.glob(os.path.join(tmp_dir, "part-*.log"))):
    with open(part_path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            text = line.rstrip("\r\n")
            if not text.strip():
                continue
            try:
                record = parser(text)
            except Exception:
                record = None
            if record is None:
                skipped += 1
                continue
            if since_ns <= record.timestamp_ns <= until_ns:
                records.append((record.timestamp_ns, text))
            else:
                skipped += 1

records.sort(key=lambda item: item[0])
absolute_out = os.path.abspath(out_file)
os.makedirs(os.path.dirname(absolute_out), exist_ok=True)
tmp_out = absolute_out + ".tmp"
with open(tmp_out, "w", encoding="utf-8", newline="\n") as handle:
    for _, text in records:
        handle.write(text + "\n")
os.replace(tmp_out, absolute_out)

targets = []
with open(os.path.join(tmp_dir, "targets.tsv"), "r", encoding="utf-8") as handle:
    for line in handle:
        line = line.rstrip("\n")
        if not line:
            continue
        pod, container = line.split("\t")[:2]
        targets.append({"pod": pod, "container": container})

if meta_file:
    absolute_meta = os.path.abspath(meta_file)
    os.makedirs(os.path.dirname(absolute_meta), exist_ok=True)
    payload = {
        "tool": tool,
        "namespace": namespace,
        "selector": selector,
        "since_time": since_time,
        "until_time": until_time,
        "since_ns": since_ns,
        "until_ns": until_ns,
        "kubectl_since_time": kubectl_since_time,
        "captured_at_ns": time.time_ns(),
        "targets": targets,
        "records": len(records),
        "skipped_lines": skipped,
        "output": out_file,
    }
    with open(absolute_meta, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")

print(json.dumps({"records": len(records), "skipped_lines": skipped}))
PY

log "${TOOL} logs within [${SINCE_TIME}, ${UNTIL_TIME}] written to ${OUT_FILE}."
