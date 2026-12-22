"""Processed-data export derived strictly from raw artifacts (protocol §12.1-§12.2).

Reads ``data/raw/blocks`` and ``data/raw/sweep`` and writes into
``data/processed`` (or ``--out``):

* ``windows.csv`` — exactly the 35-column protocol §12.2 header, one row per
  measured window;
* ``events.csv`` — one row per generator emission from ``generator.jsonl``;
* ``detections.jsonl`` — one row per parsed tool record from
  ``tool-events.jsonl``, matched against the generator ground truth.

Rules:

* raw data is read-only; processed outputs are derived only from raw files;
* archived attempts under ``run-*/attempts/`` are never read;
* pending/incomplete runs (missing ``run.json`` or ``status == "in_progress"``)
  and failed runs are skipped;
* missing values stay empty (no imputation);
* corrupt JSON in raw artifacts raises :class:`ExportError`;
* output ordering is deterministic and every output file is replaced
  atomically.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .detections import (
    Emission,
    ParseError,
    parse_emission_line,
    parse_falco_line,
    parse_tetragon_line,
    summarize_window_detections,
)
from .fortio import FortioParseError, parse_fortio

# Exact protocol §12.2 ``windows.csv`` header (must match
# data/templates/windows-template.csv; verified by tests).
WINDOWS_COLUMNS: tuple[str, ...] = (
    "run_id",
    "block_id",
    "block_index",
    "case_id",
    "network_policy",
    "runtime",
    "topology",
    "window_id",
    "order_in_run",
    "attempt",
    "started_at_ns",
    "ended_at_ns",
    "qps_target",
    "qps_achieved",
    "http_error_pct",
    "latency_p50_ms",
    "latency_p95_ms",
    "latency_p99_ms",
    "agent_cpu_cores_falco",
    "agent_cpu_cores_tetragon",
    "agent_cpu_cores_cilium",
    "agent_memory_mib_falco",
    "agent_memory_mib_tetragon",
    "node_cpu_pct_worker1",
    "node_cpu_pct_worker2",
    "event_rate_target",
    "event_rate_achieved",
    "events_emitted",
    "events_matched",
    "event_loss_pct",
    "detection_latency_p50_ms",
    "detection_latency_p95_ms",
    "fp_count",
    "gate_status",
    "notes",
)

# Protocol §12.2 ``events.csv`` columns (same fields as generator.jsonl).
EVENTS_COLUMNS: tuple[str, ...] = (
    "run_id",
    "block_id",
    "case_id",
    "window_id",
    "topology",
    "seq",
    "nonce",
    "target_rate",
    "scheduled_ns",
    "emit_before_ns",
    "emit_after_ns",
    "node",
    "pod_ip",
    "status",
)

# Protocol §12.2 ``detections.jsonl`` fields (in output order).
DETECTIONS_FIELDS: tuple[str, ...] = (
    "run_id",
    "window_id",
    "tool",
    "rule_or_policy",
    "event_ts_ns",
    "matched_nonce",
    "matched",
    "latency_ms",
    "raw_ref",
)

_WINDOW_IDS: tuple[str, ...] = ("inter", "intra")
_FAMILIES: tuple[str, ...] = ("blocks", "sweep")
_RUNTIME_TOOLS: tuple[str, ...] = ("falco", "tetragon")
_METRIC_COLUMNS: tuple[str, ...] = (
    "agent_cpu_cores_falco",
    "agent_cpu_cores_tetragon",
    "agent_cpu_cores_cilium",
    "agent_memory_mib_falco",
    "agent_memory_mib_tetragon",
    "node_cpu_pct_worker1",
    "node_cpu_pct_worker2",
)


class ExportError(RuntimeError):
    """Raised when a raw artifact needed for export is corrupt or unreadable."""


# --------------------------------------------------------------------------
# small value helpers
# --------------------------------------------------------------------------
def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _cell(value: Any) -> str:
    """Format a CSV cell; missing values stay empty (no imputation)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _int_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    text = str(value).strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        try:
            return int(float(text))
        except ValueError:
            return None


def _float_or_none(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        return None


def _trailing_int(name: str) -> int | None:
    match = re.search(r"(\d+)$", name)
    return int(match.group(1)) if match else None


def _sort_number(name: str) -> tuple[int, str]:
    number = _trailing_int(name)
    return (number if number is not None else 10**9, name)


# --------------------------------------------------------------------------
# atomic output
# --------------------------------------------------------------------------
def _atomic_write_text(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise
    return path


def _render_csv(columns: Sequence[str], rows: Iterable[Mapping[str, Any]]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(
        buffer,
        fieldnames=list(columns),
        lineterminator="\n",
        extrasaction="ignore",
    )
    writer.writeheader()
    for row in rows:
        writer.writerow({column: row.get(column, "") for column in columns})
    return buffer.getvalue()


def _render_jsonl(rows: Iterable[Mapping[str, Any]]) -> str:
    return "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)


# --------------------------------------------------------------------------
# raw readers
# --------------------------------------------------------------------------
def _read_json_object(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExportError(f"{path}: cannot read JSON: {exc}") from exc
    if not isinstance(payload, Mapping):
        raise ExportError(f"{path}: JSON root must be an object")
    return dict(payload)


def _read_lines(path: Path, *, errors: str = "strict") -> list[str]:
    try:
        with path.open("r", encoding="utf-8", errors=errors) as handle:
            return handle.read().splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise ExportError(f"{path}: cannot read file: {exc}") from exc


def _read_jsonl_objects(path: Path) -> list[tuple[int, dict[str, Any]]]:
    records: list[tuple[int, dict[str, Any]]] = []
    for line_number, line in enumerate(_read_lines(path), start=1):
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ExportError(f"{path}:{line_number}: invalid JSON: {exc}") from exc
        if not isinstance(payload, Mapping):
            raise ExportError(f"{path}:{line_number}: record must be a JSON object")
        records.append((line_number, dict(payload)))
    return records


def _raw_ref(path: Path, data_root: Path, line_number: int) -> str:
    try:
        relative = path.relative_to(data_root)
    except ValueError:
        relative = path
    return f"{relative.as_posix()}:{line_number}"


# --------------------------------------------------------------------------
# export
# --------------------------------------------------------------------------
def export_data(
    data_root: Path | str,
    out_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Derive processed ``windows.csv``, ``events.csv`` and ``detections.jsonl``.

    ``data_root`` is the canonical ``data/`` directory containing ``raw/``;
    ``out_dir`` defaults to ``<data_root>/processed``.
    """
    root = Path(data_root)
    out = Path(out_dir) if out_dir is not None else root / "processed"
    raw = root / "raw"

    window_rows: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    event_rows: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    detection_rows: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    blocks_exported = 0
    runs_exported = 0
    event_index = 0
    detection_index = 0

    for family_order, family in enumerate(_FAMILIES):
        family_dir = raw / family
        if not family_dir.is_dir():
            continue
        block_dirs = sorted(
            (
                entry
                for entry in family_dir.iterdir()
                if entry.is_dir() and entry.name.startswith("block-")
            ),
            key=lambda path: _sort_number(path.name),
        )
        for block_path in block_dirs:
            block_file = block_path / "block.json"
            if not block_file.is_file():
                continue
            block_doc = _read_json_object(block_file)
            block_index = _int_or_none(block_doc.get("block_index"))
            if block_index is None:
                block_index = _trailing_int(block_path.name)
            if block_index is None or block_index < 1:
                raise ExportError(f"{block_file}: missing or invalid block_index")
            block_id = _text(block_doc.get("block_id") or f"block-{block_index:03d}")
            blocks_exported += 1

            run_dirs = sorted(
                (
                    entry
                    for entry in block_path.iterdir()
                    if entry.is_dir() and entry.name.startswith("run-")
                ),
                key=lambda path: _sort_number(path.name),
            )
            for run_path in run_dirs:
                run_file = run_path / "run.json"
                if not run_file.is_file():
                    continue  # pending run
                run_doc = _read_json_object(run_file)
                run_status = _text(run_doc.get("status"))
                if run_status not in ("valid", "invalid"):
                    # in-progress, interrupted or failed runs are not exported
                    continue
                runs_exported += 1

                run_id_fallback = _text(run_doc.get("run_id"))
                case_id_fallback = _text(run_doc.get("case_id"))
                runtime = _text(run_doc.get("runtime"))
                network_policy = _text(run_doc.get("network_policy"))

                for window_order, window_name in enumerate(_WINDOW_IDS):
                    window_path = run_path / window_name
                    if not window_path.is_dir():
                        continue
                    window_file = window_path / "window.json"
                    if not window_file.is_file():
                        continue  # pending/incomplete window
                    window_doc = _read_json_object(window_file)

                    run_id = _text(window_doc.get("run_id") or run_id_fallback)
                    case_id = _text(window_doc.get("case_id") or case_id_fallback)
                    window_id = _text(window_doc.get("window_id") or window_name)
                    topology = _text(window_doc.get("topology"))
                    window_block_id = _text(window_doc.get("block_id") or block_id)
                    started_at_ns = _int_or_none(window_doc.get("started_at_ns"))
                    ended_at_ns = _int_or_none(window_doc.get("ended_at_ns"))
                    measurement_seconds = _float_or_none(window_doc.get("measurement_seconds"))

                    # ---- Fortio outcome (raw fortio.json) ----------------
                    fortio_summary = None
                    fortio_file = window_path / "fortio.json"
                    if fortio_file.is_file():
                        fortio_doc = _read_json_object(fortio_file)
                        try:
                            fortio_summary = parse_fortio(fortio_doc)
                        except FortioParseError as exc:
                            raise ExportError(f"{fortio_file}: invalid Fortio JSON: {exc}") from exc

                    # ---- Prometheus resource metrics (raw metrics.json) --
                    metrics_values: Mapping[str, Any] = {}
                    metrics_file = window_path / "metrics.json"
                    if metrics_file.is_file():
                        metrics_doc = _read_json_object(metrics_file)
                        raw_metrics = metrics_doc.get("metrics")
                        if raw_metrics is None:
                            metrics_values = {}
                        elif isinstance(raw_metrics, Mapping):
                            metrics_values = raw_metrics
                        else:
                            raise ExportError(f"{metrics_file}: 'metrics' must be a JSON object")

                    # ---- generator emissions (raw generator.jsonl) -------
                    generator_file = window_path / "generator.jsonl"
                    generator_exists = generator_file.is_file()
                    emit_records: list[dict[str, Any]] = []
                    emissions: list[Emission] = []
                    if generator_exists:
                        for line_number, record in _read_jsonl_objects(generator_file):
                            emit_records.append(record)
                            try:
                                emissions.append(parse_emission_line(json.dumps(record)))
                            except (ParseError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                                raise ExportError(
                                    f"{generator_file}:{line_number}: invalid emission record: {exc}"
                                ) from exc
                            event_rows.append(
                                (
                                    (
                                        family_order,
                                        block_index,
                                        run_id,
                                        window_order,
                                        _int_or_none(record.get("seq")) or 0,
                                        event_index,
                                    ),
                                    {
                                        column: _cell(record.get(column))
                                        for column in EVENTS_COLUMNS
                                    },
                                )
                            )
                            event_index += 1

                    emitted = [
                        record
                        for record in emit_records
                        if str(record.get("status", "emitted")) == "emitted"
                        and str(record.get("nonce", "")).startswith("evt-")
                    ]
                    if generator_exists:
                        events_emitted: int | None = len(emitted)
                        event_rate_achieved: float | None = (
                            events_emitted / measurement_seconds
                            if measurement_seconds is not None and measurement_seconds > 0
                            else None
                        )
                    else:
                        events_emitted = None
                        event_rate_achieved = None

                    # ---- ground truth for detection matching -------------
                    ground_by_nonce: dict[str, Emission] = {}
                    if generator_exists:
                        for emission in emissions:
                            if (
                                emission.window_id == window_id
                                and emission.status == "emitted"
                                and emission.emit_before_ns is not None
                            ):
                                ground_by_nonce[emission.nonce] = emission

                    # ---- tool records and detections (single parse pass) --
                    tool_file = window_path / "tool-events.jsonl"
                    matched_records: list[Any] = []
                    if runtime in _RUNTIME_TOOLS and tool_file.is_file():
                        parser = parse_falco_line if runtime == "falco" else parse_tetragon_line
                        for line_number, raw_line in enumerate(
                            _read_lines(tool_file, errors="replace"), start=1
                        ):
                            try:
                                parsed = parser(raw_line)
                            except (ParseError, ValueError, TypeError):
                                parsed = None
                            if parsed is None:
                                continue
                            matched_records.append(parsed)
                            in_window = (
                                started_at_ns is not None
                                and ended_at_ns is not None
                                and started_at_ns <= parsed.timestamp_ns <= ended_at_ns
                            )
                            emission = (
                                ground_by_nonce.get(parsed.nonce)
                                if parsed.nonce is not None
                                else None
                            )
                            matched = bool(parsed.in_scope and in_window and emission is not None)
                            matched_nonce: str | None = None
                            latency_ms: float | None = None
                            if matched and emission is not None and parsed.nonce is not None:
                                matched_nonce = parsed.nonce
                                latency_ms = (
                                    parsed.timestamp_ns - int(emission.emit_before_ns)
                                ) / 1_000_000.0
                            detection_rows.append(
                                (
                                    (
                                        family_order,
                                        block_index,
                                        run_id,
                                        window_order,
                                        int(parsed.timestamp_ns),
                                        detection_index,
                                    ),
                                    {
                                        "run_id": run_id,
                                        "window_id": window_id,
                                        "tool": parsed.tool,
                                        "rule_or_policy": parsed.rule_or_policy,
                                        "event_ts_ns": parsed.timestamp_ns,
                                        "matched_nonce": matched_nonce,
                                        "matched": matched,
                                        "latency_ms": latency_ms,
                                        "raw_ref": _raw_ref(tool_file, root, line_number),
                                    },
                                )
                            )
                            detection_index += 1

                    detection_fields: dict[str, Any] = {
                        "events_matched": None,
                        "event_loss_pct": None,
                        "detection_latency_p50_ms": None,
                        "detection_latency_p95_ms": None,
                        "fp_count": None,
                    }
                    if (
                        runtime in _RUNTIME_TOOLS
                        and generator_exists
                        and tool_file.is_file()
                        and started_at_ns is not None
                        and ended_at_ns is not None
                    ):
                        summary = summarize_window_detections(
                            emissions,
                            matched_records,
                            window_id=window_id,
                            window_start_ns=started_at_ns,
                            window_end_ns=ended_at_ns,
                        )
                        detection_fields = {
                            "events_matched": summary.matched_unique,
                            "event_loss_pct": summary.loss_pct,
                            "detection_latency_p50_ms": summary.latency_p50_ms,
                            "detection_latency_p95_ms": summary.latency_p95_ms,
                            "fp_count": summary.fp_count,
                        }

                    failure_reasons = window_doc.get("failure_reasons") or []
                    if isinstance(failure_reasons, str):
                        failure_reasons = [failure_reasons]
                    notes = "; ".join(str(reason) for reason in failure_reasons)

                    row: dict[str, Any] = {
                        "run_id": run_id,
                        "block_id": window_block_id,
                        "block_index": block_index,
                        "case_id": case_id,
                        "network_policy": network_policy,
                        "runtime": runtime,
                        "topology": topology,
                        "window_id": window_id,
                        "order_in_run": _cell(window_doc.get("order_in_run")),
                        "attempt": _cell(window_doc.get("attempt", run_doc.get("attempt"))),
                        "started_at_ns": _cell(started_at_ns),
                        "ended_at_ns": _cell(ended_at_ns),
                        "qps_target": _cell(window_doc.get("qps_target")),
                        "qps_achieved": _cell(
                            None if fortio_summary is None else fortio_summary.actual_qps
                        ),
                        "http_error_pct": _cell(
                            None if fortio_summary is None else fortio_summary.error_pct
                        ),
                        "latency_p50_ms": _cell(
                            None if fortio_summary is None else fortio_summary.p50_ms
                        ),
                        "latency_p95_ms": _cell(
                            None if fortio_summary is None else fortio_summary.p95_ms
                        ),
                        "latency_p99_ms": _cell(
                            None if fortio_summary is None else fortio_summary.p99_ms
                        ),
                        "event_rate_target": _cell(window_doc.get("event_rate_target")),
                        "event_rate_achieved": _cell(event_rate_achieved),
                        "events_emitted": _cell(events_emitted),
                        "events_matched": _cell(detection_fields["events_matched"]),
                        "event_loss_pct": _cell(detection_fields["event_loss_pct"]),
                        "detection_latency_p50_ms": _cell(
                            detection_fields["detection_latency_p50_ms"]
                        ),
                        "detection_latency_p95_ms": _cell(
                            detection_fields["detection_latency_p95_ms"]
                        ),
                        "fp_count": _cell(detection_fields["fp_count"]),
                        "gate_status": _text(window_doc.get("status")),
                        "notes": notes,
                    }
                    for column in _METRIC_COLUMNS:
                        row[column] = _cell(metrics_values.get(column))
                    window_rows.append(
                        (
                            (
                                family_order,
                                block_index,
                                run_id,
                                window_order,
                                run_path.name,
                            ),
                            row,
                        )
                    )

    windows_sorted = [row for _, row in sorted(window_rows, key=lambda item: item[0])]
    events_sorted = [row for _, row in sorted(event_rows, key=lambda item: item[0])]
    detections_sorted = [row for _, row in sorted(detection_rows, key=lambda item: item[0])]

    windows_csv = out / "windows.csv"
    events_csv = out / "events.csv"
    detections_jsonl = out / "detections.jsonl"
    _atomic_write_text(windows_csv, _render_csv(WINDOWS_COLUMNS, windows_sorted))
    _atomic_write_text(events_csv, _render_csv(EVENTS_COLUMNS, events_sorted))
    _atomic_write_text(detections_jsonl, _render_jsonl(detections_sorted))

    return {
        "status": "ok",
        "data_root": str(root),
        "out": str(out),
        "counts": {
            "blocks": blocks_exported,
            "runs": runs_exported,
            "windows": len(windows_sorted),
            "events": len(events_sorted),
            "detections": len(detections_sorted),
        },
        "files": {
            "windows_csv": str(windows_csv),
            "events_csv": str(events_csv),
            "detections_jsonl": str(detections_jsonl),
        },
    }


__all__: Sequence[str] = (
    "DETECTIONS_FIELDS",
    "EVENTS_COLUMNS",
    "ExportError",
    "WINDOWS_COLUMNS",
    "export_data",
)
