#!/usr/bin/env python3
"""Summarize measured CSV rows; no values are generated or imputed."""
import csv
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path

NUMERIC_FIELDS = [
    "detection_ms", "cpu_avg_millicores", "memory_avg_mib", "throughput_mbps",
    "latency_avg_ms", "latency_p95_ms", "latency_p99_ms", "packet_loss_percent",
    "policy_update_ms", "unauthorized_attempts", "blocked_attempts",
    "detection_tp", "detection_fp", "detection_fn", "detection_tn",
]

def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {Path(sys.argv[0]).name} path/to/measurements.csv", file=sys.stderr)
        return 2
    source = Path(sys.argv[1])
    if not source.is_file():
        print(f"Input file not found: {source}", file=sys.stderr)
        return 2
    grouped = defaultdict(lambda: defaultdict(list))
    with source.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        required = {"case_id", "scenario"}
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            print("CSV must include case_id and scenario columns.", file=sys.stderr)
            return 2
        for row in reader:
            key = (row.get("case_id", "").strip(), row.get("scenario", "").strip())
            if not all(key):
                continue
            for field in NUMERIC_FIELDS:
                raw = (row.get(field) or "").strip()
                if not raw:
                    continue
                try:
                    value = float(raw)
                    if math.isfinite(value):
                        grouped[key][field].append(value)
                except ValueError:
                    print(f"Warning: ignoring non-numeric {field}={raw!r} in {key}", file=sys.stderr)

    out = source.with_name("summary.csv")
    columns = ["case_id", "scenario", "metric", "n", "mean", "median", "sample_stdev"]
    with out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for (case_id, scenario) in sorted(grouped):
            for metric in NUMERIC_FIELDS:
                values = grouped[(case_id, scenario)].get(metric, [])
                if not values:
                    continue
                writer.writerow({
                    "case_id": case_id,
                    "scenario": scenario,
                    "metric": metric,
                    "n": len(values),
                    "mean": f"{statistics.mean(values):.6f}",
                    "median": f"{statistics.median(values):.6f}",
                    "sample_stdev": f"{statistics.stdev(values):.6f}" if len(values) > 1 else "",
                })
    print(f"Summary written to {out}")
    print("Note: summary statistics are computed only from numeric values present in the input CSV.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
