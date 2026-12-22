"""Tests for bench.export: raw-to-processed derivation (protocol §12.1-§12.2).

A synthetic ``data/raw`` tree is built in a temporary directory with main and
sweep blocks, archived attempts, pending/failed runs and windows, and runtime
tool logs. Every processed output is derived strictly from those raw files; no
cluster or network access is required.
"""

from __future__ import annotations

import csv
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any

from bench.design import plan_main_block
from bench.detections import (
    DEFAULT_FALCO_RULE,
    DEFAULT_SCOPE_BINARY,
    DEFAULT_TETRAGON_POLICY,
)
from bench.export import (
    DETECTIONS_FIELDS,
    EVENTS_COLUMNS,
    WINDOWS_COLUMNS,
    ExportError,
    export_data,
)
from bench.matrix import REPO_ROOT, load_design
from bench.runner import Runner
from bench.settings import WindowSettings, build_settings
from bench.stats import percentile

try:  # ``unittest discover -s tests`` puts tests/ on sys.path
    from test_runner import FakeBackend
except ImportError:  # pragma: no cover - direct ``python -m unittest tests.test_export``
    from tests.test_runner import FakeBackend

BASE_NS = 1_790_000_000_000_000_000
SECOND_NS = 1_000_000_000

FAST_WINDOWS = WindowSettings(
    warmup_seconds=0.5,
    measurement_seconds=0.5,
    quiescence_seconds=0.5,
    quiescence_max_wait_seconds=1.0,
    cooldown_seconds=0.0,
    sweep_warmup_seconds=0.5,
    sweep_min_events=1,
)


# --------------------------------------------------------------------------
# raw artifact builders
# --------------------------------------------------------------------------
def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    write_text(path, "".join(json.dumps(record) + "\n" for record in records))


def fortio_doc(
    run_id: str,
    window_id: str,
    *,
    qps: float = 60.0,
    duration: float = 2.0,
    p95_s: float = 0.008,
) -> dict[str, Any]:
    total = max(1, int(round(qps * duration)))
    return {
        "URL": "http://web-w2.tenant-a.svc.cluster.local/",
        "Labels": f"{run_id}-{window_id}",
        "RequestedQPS": str(qps),
        "ActualQPS": qps,
        "ActualDuration": duration,
        "DurationHistogram": {
            "Count": total,
            "Min": 0.001,
            "Max": 0.05,
            "Percentiles": [
                {"Percentage": 50, "Value": 0.002},
                {"Percentage": 95, "Value": p95_s},
                {"Percentage": 99, "Value": 0.012},
            ],
            "Data": [],
        },
        "StatusCodes": {"200": total},
        "ConnectionErrors": 0,
    }


def full_metrics(**overrides: Any) -> dict[str, Any]:
    metrics: dict[str, Any] = {
        "agent_cpu_cores_falco": 0.11,
        "agent_memory_mib_falco": 201.5,
        "agent_cpu_cores_tetragon": 0.12,
        "agent_memory_mib_tetragon": 202.5,
        "agent_cpu_cores_cilium": 0.13,
        "agent_memory_mib_cilium": 150.0,
        "node_cpu_pct_worker1": 25.5,
        "node_memory_pct_worker1": 40.5,
        "node_cpu_pct_worker2": 26.5,
        "node_memory_pct_worker2": 41.5,
    }
    metrics.update(overrides)
    return metrics


def emission(
    run_id: str,
    block_id: str,
    case_id: str,
    window_id: str,
    topology: str,
    seq: int,
    *,
    emit_ns: int,
    status: str = "emitted",
    rate: float = 2.0,
) -> dict[str, Any]:
    return {
        "run_id": run_id,
        "block_id": block_id,
        "case_id": case_id,
        "window_id": window_id,
        "topology": topology,
        "seq": seq,
        "nonce": f"evt-{run_id}-{window_id}-{seq}",
        "target_rate": rate,
        "scheduled_ns": emit_ns,
        "emit_before_ns": emit_ns,
        "emit_after_ns": emit_ns + 2_000_000,
        "node": "worker-1",
        "pod_ip": "10.244.1.50",
        "status": status,
    }


def falco_line(nonce: str, ts_ns: int, *, rule: str = DEFAULT_FALCO_RULE) -> str:
    return json.dumps(
        {
            "rule": rule,
            "priority": "Notice",
            "time": ts_ns,
            "output": f"Notice {rule} (proc.cmdline=/usr/local/bin/python -c pass {nonce})",
            "output_fields": {"proc.cmdline": f"/usr/local/bin/python -c pass {nonce}"},
        }
    )


def tetragon_line(nonce: str, ts_ns: int) -> str:
    return json.dumps(
        {
            "process_exec": {
                "process": {
                    "binary": DEFAULT_SCOPE_BINARY,
                    "arguments": f"-c pass {nonce}",
                    "start_time": ts_ns,
                },
                "time": ts_ns,
            }
        }
    )


def write_window(
    window_dir: Path,
    *,
    run_id: str,
    block_id: str,
    case_id: str,
    window_id: str,
    topology: str,
    started_at_ns: int,
    ended_at_ns: int,
    order_in_run: int = 1,
    attempt: int = 1,
    status: str = "valid",
    failure_reasons: list[str] | None = None,
    qps_target: float | None = 60.0,
    event_rate_target: float = 2.0,
    measurement_seconds: float | None = 2.0,
    fortio: dict[str, Any] | None = None,
    metrics: dict[str, Any] | None = None,
    generator_records: list[dict[str, Any]] | None = None,
    tool_lines: list[str] | None = None,
    write_window_json: bool = True,
) -> None:
    window_dir.mkdir(parents=True, exist_ok=True)
    if write_window_json:
        write_json(
            window_dir / "window.json",
            {
                "run_id": run_id,
                "block_id": block_id,
                "case_id": case_id,
                "window_id": window_id,
                "topology": topology,
                "order_in_run": order_in_run,
                "attempt": attempt,
                "qps_target": qps_target,
                "event_rate_target": event_rate_target,
                "measurement_seconds": measurement_seconds,
                "started_at_ns": started_at_ns,
                "ended_at_ns": ended_at_ns,
                "status": status,
                "failure_reasons": failure_reasons or [],
            },
        )
    if fortio is not None:
        write_json(window_dir / "fortio.json", fortio)
    if metrics is not None:
        write_json(window_dir / "metrics.json", {"metrics": metrics})
    if generator_records is not None:
        write_jsonl(window_dir / "generator.jsonl", generator_records)
    if tool_lines is not None:
        write_text(
            window_dir / "tool-events.jsonl",
            "\n".join(tool_lines) + ("\n" if tool_lines else ""),
        )


# --------------------------------------------------------------------------
# full fixture
# --------------------------------------------------------------------------
def build_fixture(data: Path) -> Path:
    raw = data / "raw"

    # ---------------- main block 001 ----------------
    block = raw / "blocks" / "block-001"
    write_json(
        block / "block.json",
        {
            "block_id": "block-001",
            "block_index": 1,
            "kind": "pilot",
            "matrix_id": "v2-2x3",
            "case_order": ["base", "falco"],
            "window_order": "inter-first",
        },
    )
    write_json(block / "block-state.json", {"status": "completed"})
    write_text(block / "notes.txt", "not a run directory")

    base_run = block / "run-01-base"
    write_json(
        base_run / "run.json",
        {
            "run_id": "b001-r01-base",
            "block_id": "block-001",
            "block_index": 1,
            "case_id": "base",
            "network_policy": "off",
            "runtime": "none",
            "status": "valid",
            "attempt": 1,
            "window_order": "inter-first",
        },
    )
    # Archived attempt: must never reach processed outputs.
    archived_start = BASE_NS - 500 * SECOND_NS
    write_json(
        base_run / "attempts" / "attempt-01" / "run.json",
        {"run_id": "b001-r01-base", "status": "invalid", "attempt": 1},
    )
    write_window(
        base_run / "attempts" / "attempt-01" / "inter",
        run_id="b001-r01-base",
        block_id="block-001",
        case_id="base",
        window_id="inter",
        topology="inter-node",
        started_at_ns=archived_start,
        ended_at_ns=archived_start + 2 * SECOND_NS,
        status="invalid",
        failure_reasons=["archived attempt should never be exported"],
        fortio=fortio_doc("b001-r01-base", "inter", qps=1.0, p95_s=0.999),
        generator_records=[
            emission(
                "b001-r01-base",
                "block-001",
                "base",
                "inter",
                "inter-node",
                1,
                emit_ns=archived_start,
            )
        ],
    )

    base_inter_start = BASE_NS
    write_window(
        base_run / "inter",
        run_id="b001-r01-base",
        block_id="block-001",
        case_id="base",
        window_id="inter",
        topology="inter-node",
        started_at_ns=base_inter_start,
        ended_at_ns=base_inter_start + 2 * SECOND_NS,
        order_in_run=1,
        attempt=1,
        fortio=fortio_doc("b001-r01-base", "inter", qps=60.0, p95_s=0.008),
        metrics=full_metrics(),
        generator_records=[
            emission(
                "b001-r01-base", "block-001", "base", "inter", "inter-node", 1,
                emit_ns=base_inter_start,
            ),
            emission(
                "b001-r01-base", "block-001", "base", "inter", "inter-node", 2,
                emit_ns=base_inter_start + SECOND_NS,
            ),
            emission(
                "b001-r01-base", "block-001", "base", "inter", "inter-node", 3,
                emit_ns=base_inter_start + 2 * SECOND_NS, status="failed",
            ),
        ],
    )
    base_intra_start = base_inter_start + 10 * SECOND_NS
    write_window(
        base_run / "intra",
        run_id="b001-r01-base",
        block_id="block-001",
        case_id="base",
        window_id="intra",
        topology="intra-node",
        started_at_ns=base_intra_start,
        ended_at_ns=base_intra_start + 2 * SECOND_NS,
        order_in_run=2,
        attempt=1,
        qps_target=40.0,
        fortio=fortio_doc("b001-r01-base", "intra", qps=40.0, p95_s=0.005),
        generator_records=[
            emission(
                "b001-r01-base", "block-001", "base", "intra", "intra-node", 1,
                emit_ns=base_intra_start,
            )
        ],
    )

    falco_run = block / "run-02-falco"
    write_json(
        falco_run / "run.json",
        {
            "run_id": "b001-r02-falco",
            "block_id": "block-001",
            "block_index": 1,
            "case_id": "falco",
            "network_policy": "off",
            "runtime": "falco",
            "status": "valid",
            "attempt": 2,
            "window_order": "inter-first",
        },
    )
    falco_start = BASE_NS + 20 * SECOND_NS
    falco_end = falco_start + 2 * SECOND_NS
    falco_emissions = [
        emission(
            "b001-r02-falco", "block-001", "falco", "inter", "inter-node", 1,
            emit_ns=falco_start,
        ),
        emission(
            "b001-r02-falco", "block-001", "falco", "inter", "inter-node", 2,
            emit_ns=falco_start + SECOND_NS,
        ),
    ]
    nonce1 = falco_emissions[0]["nonce"]
    nonce2 = falco_emissions[1]["nonce"]
    write_window(
        falco_run / "inter",
        run_id="b001-r02-falco",
        block_id="block-001",
        case_id="falco",
        window_id="inter",
        topology="inter-node",
        started_at_ns=falco_start,
        ended_at_ns=falco_end,
        order_in_run=1,
        attempt=2,
        status="invalid",
        failure_reasons=["G5: first reason", "G6: second reason"],
        fortio=fortio_doc("b001-r02-falco", "inter", qps=60.0, p95_s=0.0095),
        metrics=full_metrics(
            agent_cpu_cores_falco=0.21, agent_memory_mib_falco=222.0
        ),
        generator_records=falco_emissions,
        tool_lines=[
            "[falco] non-json banner line",
            falco_line(nonce1, falco_start + 5_000_000),
            falco_line(
                nonce2,
                falco_start + SECOND_NS + 3_000_000,
                rule="Terminal shell in container",
            ),
            falco_line(
                "evt-b001-r02-falco-inter-999",
                falco_start + SECOND_NS + 4_000_000,
            ),
            falco_line(nonce2, falco_end + SECOND_NS),
            "",
        ],
    )
    # Pending window without window.json: ignored completely.
    write_window(
        falco_run / "intra",
        run_id="b001-r02-falco",
        block_id="block-001",
        case_id="falco",
        window_id="intra",
        topology="intra-node",
        started_at_ns=falco_start + 10 * SECOND_NS,
        ended_at_ns=falco_start + 12 * SECOND_NS,
        order_in_run=2,
        attempt=2,
        write_window_json=False,
        fortio=fortio_doc("b001-r02-falco", "intra", qps=40.0, p95_s=0.005),
        generator_records=[
            emission(
                "b001-r02-falco", "block-001", "falco", "intra", "intra-node", 1,
                emit_ns=falco_start + 10 * SECOND_NS,
            )
        ],
    )

    # In-progress run: skipped entirely.
    tetragon_run = block / "run-03-tetragon"
    write_json(
        tetragon_run / "run.json",
        {
            "run_id": "b001-r03-tetragon",
            "block_id": "block-001",
            "block_index": 1,
            "case_id": "tetragon",
            "network_policy": "off",
            "runtime": "tetragon",
            "status": "in_progress",
            "attempt": 1,
        },
    )
    write_window(
        tetragon_run / "inter",
        run_id="b001-r03-tetragon",
        block_id="block-001",
        case_id="tetragon",
        window_id="inter",
        topology="inter-node",
        started_at_ns=BASE_NS + 30 * SECOND_NS,
        ended_at_ns=BASE_NS + 32 * SECOND_NS,
        fortio=fortio_doc("b001-r03-tetragon", "inter", qps=60.0, p95_s=0.02),
        generator_records=[
            emission(
                "b001-r03-tetragon", "block-001", "tetragon", "inter", "inter-node", 1,
                emit_ns=BASE_NS + 30 * SECOND_NS,
            )
        ],
    )

    # Failed run and a run directory without run.json: both skipped.
    failed_run = block / "run-04-tetragon"
    write_json(
        failed_run / "run.json",
        {
            "run_id": "b001-r04-tetragon",
            "block_id": "block-001",
            "block_index": 1,
            "case_id": "tetragon",
            "network_policy": "off",
            "runtime": "tetragon",
            "status": "failed",
            "attempt": 1,
        },
    )
    write_window(
        failed_run / "inter",
        run_id="b001-r04-tetragon",
        block_id="block-001",
        case_id="tetragon",
        window_id="inter",
        topology="inter-node",
        started_at_ns=BASE_NS + 40 * SECOND_NS,
        ended_at_ns=BASE_NS + 42 * SECOND_NS,
    )
    write_window(
        block / "run-05-falco" / "inter",
        run_id="b001-r05-falco",
        block_id="block-001",
        case_id="falco",
        window_id="inter",
        topology="inter-node",
        started_at_ns=BASE_NS + 50 * SECOND_NS,
        ended_at_ns=BASE_NS + 52 * SECOND_NS,
    )

    # Block directory without block.json: skipped silently.
    orphan_block = raw / "blocks" / "block-003"
    write_window(
        orphan_block / "run-01-base" / "inter",
        run_id="b003-r01-base",
        block_id="block-003",
        case_id="base",
        window_id="inter",
        topology="inter-node",
        started_at_ns=BASE_NS + 60 * SECOND_NS,
        ended_at_ns=BASE_NS + 62 * SECOND_NS,
    )

    # ---------------- sweep block 001 ----------------
    sweep_block = raw / "sweep" / "block-001"
    write_json(
        sweep_block / "block.json",
        {
            "block_id": "block-001",
            "block_index": 1,
            "kind": "sweep",
            "matrix_id": "v2-2x3",
            "window_order": "inter-only",
        },
    )
    sweep_start = BASE_NS + 100 * SECOND_NS
    sweep_emissions = [
        emission(
            "b001-r01-np-falco-r10", "block-001", "np-falco", "inter", "inter-node", 1,
            emit_ns=sweep_start, rate=10.0,
        ),
        emission(
            "b001-r01-np-falco-r10", "block-001", "np-falco", "inter", "inter-node", 2,
            emit_ns=sweep_start + SECOND_NS, rate=10.0,
        ),
    ]
    write_json(
        sweep_block / "run-01-np-falco-r10" / "run.json",
        {
            "run_id": "b001-r01-np-falco-r10",
            "block_id": "block-001",
            "block_index": 1,
            "case_id": "np-falco",
            "network_policy": "on",
            "runtime": "falco",
            "status": "valid",
            "attempt": 1,
            "window_order": "inter-only",
        },
    )
    write_window(
        sweep_block / "run-01-np-falco-r10" / "inter",
        run_id="b001-r01-np-falco-r10",
        block_id="block-001",
        case_id="np-falco",
        window_id="inter",
        topology="inter-node",
        started_at_ns=sweep_start,
        ended_at_ns=sweep_start + 2 * SECOND_NS,
        qps_target=55.0,
        event_rate_target=10.0,
        fortio=fortio_doc("b001-r01-np-falco-r10", "inter", qps=55.0, p95_s=0.012),
        metrics=full_metrics(agent_cpu_cores_falco=0.33),
        generator_records=sweep_emissions,
        tool_lines=[
            falco_line(
                sweep_emissions[0]["nonce"],
                sweep_emissions[0]["emit_before_ns"] + 3_000_000,
            ),
            falco_line(
                sweep_emissions[1]["nonce"],
                sweep_emissions[1]["emit_before_ns"] + 4_000_000,
            ),
        ],
    )

    # Missing fortio/metrics/generator and a tetragon record: blank cells, rows kept.
    tet_start = BASE_NS + 120 * SECOND_NS
    write_json(
        sweep_block / "run-02-np-tetragon-r50" / "run.json",
        {
            "run_id": "b001-r02-np-tetragon-r50",
            "block_id": "block-001",
            "block_index": 1,
            "case_id": "np-tetragon",
            "network_policy": "on",
            "runtime": "tetragon",
            "status": "valid",
            "attempt": 1,
            "window_order": "inter-only",
        },
    )
    write_window(
        sweep_block / "run-02-np-tetragon-r50" / "inter",
        run_id="b001-r02-np-tetragon-r50",
        block_id="block-001",
        case_id="np-tetragon",
        window_id="inter",
        topology="inter-node",
        started_at_ns=tet_start,
        ended_at_ns=tet_start + 2 * SECOND_NS,
        qps_target=55.0,
        event_rate_target=50.0,
        tool_lines=[
            tetragon_line("evt-b001-r02-np-tetragon-r50-inter-1", tet_start + SECOND_NS),
            "not-json-at-all",
        ],
    )
    return data


def minimal_fixture(data: Path) -> dict[str, Path]:
    """Smallest valid raw tree: one block, one runtime run, one inter window."""
    block = data / "raw" / "blocks" / "block-001"
    write_json(block / "block.json", {"block_id": "block-001", "block_index": 1})
    run = block / "run-01-base"
    write_json(
        run / "run.json",
        {
            "run_id": "b001-r01-falco",
            "case_id": "falco",
            "network_policy": "off",
            "runtime": "falco",
            "status": "valid",
            "attempt": 1,
        },
    )
    window = run / "inter"
    write_window(
        window,
        run_id="b001-r01-falco",
        block_id="block-001",
        case_id="falco",
        window_id="inter",
        topology="inter-node",
        started_at_ns=BASE_NS,
        ended_at_ns=BASE_NS + 2 * SECOND_NS,
        fortio=fortio_doc("b001-r01-falco", "inter"),
        metrics=full_metrics(),
        generator_records=[
            emission(
                "b001-r01-falco", "block-001", "falco", "inter", "inter-node", 1,
                emit_ns=BASE_NS,
            )
        ],
        tool_lines=[falco_line("evt-b001-r01-falco-inter-1", BASE_NS + 1_000_000)],
    )
    return {
        "block_json": block / "block.json",
        "run_json": run / "run.json",
        "window_json": window / "window.json",
        "fortio_json": window / "fortio.json",
        "metrics_json": window / "metrics.json",
        "generator_jsonl": window / "generator.jsonl",
        "tool_events_jsonl": window / "tool-events.jsonl",
        "window": window,
    }


def read_csv_rows(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        rows = list(reader)
        return list(reader.fieldnames or []), rows


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def snapshot_tree(root: Path) -> dict[str, bytes]:
    if not root.exists():
        return {}
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


# --------------------------------------------------------------------------
# schema
# --------------------------------------------------------------------------
class ExportSchemaTests(unittest.TestCase):
    def test_windows_columns_match_protocol_template(self) -> None:
        template = REPO_ROOT / "data" / "templates" / "windows-template.csv"
        with template.open("r", encoding="utf-8", newline="") as handle:
            header = next(csv.reader(handle))
        self.assertEqual(len(header), 35)
        self.assertEqual(tuple(header), WINDOWS_COLUMNS)
        self.assertEqual(len(WINDOWS_COLUMNS), 35)
        self.assertEqual(len(set(WINDOWS_COLUMNS)), 35)

    def test_events_and_detection_field_lists(self) -> None:
        self.assertEqual(
            EVENTS_COLUMNS,
            (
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
            ),
        )
        self.assertEqual(
            DETECTIONS_FIELDS,
            (
                "run_id",
                "window_id",
                "tool",
                "rule_or_policy",
                "event_ts_ns",
                "matched_nonce",
                "matched",
                "latency_ms",
                "raw_ref",
            ),
        )


# --------------------------------------------------------------------------
# full fixture export
# --------------------------------------------------------------------------
class ExportFixtureTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.data = build_fixture(self.root / "data")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def export(self, **kwargs: Any) -> dict[str, Any]:
        return export_data(self.data, **kwargs)

    def test_summary_and_file_creation(self) -> None:
        summary = self.export()
        out = self.data / "processed"
        self.assertEqual(summary["status"], "ok")
        self.assertEqual(summary["data_root"], str(self.data))
        self.assertEqual(summary["out"], str(out))
        self.assertEqual(
            summary["counts"],
            {"blocks": 2, "runs": 4, "windows": 5, "events": 8, "detections": 7},
        )
        self.assertEqual(
            summary["files"],
            {
                "windows_csv": str(out / "windows.csv"),
                "events_csv": str(out / "events.csv"),
                "detections_jsonl": str(out / "detections.jsonl"),
            },
        )
        for key in ("windows_csv", "events_csv", "detections_jsonl"):
            self.assertTrue(Path(summary["files"][key]).is_file(), key)
        self.assertEqual(
            sorted(path.name for path in out.iterdir()),
            ["detections.jsonl", "events.csv", "windows.csv"],
        )

    def test_windows_csv_rows_and_order(self) -> None:
        self.export()
        header, rows = read_csv_rows(self.data / "processed" / "windows.csv")
        self.assertEqual(tuple(header), WINDOWS_COLUMNS)
        self.assertEqual(
            [(row["run_id"], row["window_id"]) for row in rows],
            [
                ("b001-r01-base", "inter"),
                ("b001-r01-base", "intra"),
                ("b001-r02-falco", "inter"),
                ("b001-r01-np-falco-r10", "inter"),
                ("b001-r02-np-tetragon-r50", "inter"),
            ],
        )
        self.assertEqual([row["block_index"] for row in rows], ["1", "1", "1", "1", "1"])
        self.assertEqual(rows[0]["notes"], "")

        base_inter, base_intra, falco_inter, sweep_falco, sweep_tetragon = rows

        # --- base inter: full data, one failed emission excluded from count ---
        self.assertEqual(base_inter["block_id"], "block-001")
        self.assertEqual(base_inter["case_id"], "base")
        self.assertEqual(base_inter["network_policy"], "off")
        self.assertEqual(base_inter["runtime"], "none")
        self.assertEqual(base_inter["topology"], "inter-node")
        self.assertEqual(base_inter["order_in_run"], "1")
        self.assertEqual(base_inter["attempt"], "1")
        self.assertEqual(base_inter["started_at_ns"], str(BASE_NS))
        self.assertEqual(base_inter["ended_at_ns"], str(BASE_NS + 2 * SECOND_NS))
        self.assertEqual(float(base_inter["qps_target"]), 60.0)
        self.assertEqual(float(base_inter["qps_achieved"]), 60.0)
        self.assertEqual(float(base_inter["http_error_pct"]), 0.0)
        self.assertAlmostEqual(float(base_inter["latency_p50_ms"]), 2.0)
        self.assertAlmostEqual(float(base_inter["latency_p95_ms"]), 8.0)
        self.assertAlmostEqual(float(base_inter["latency_p99_ms"]), 12.0)
        self.assertEqual(float(base_inter["agent_cpu_cores_falco"]), 0.11)
        self.assertEqual(float(base_inter["agent_cpu_cores_tetragon"]), 0.12)
        self.assertEqual(float(base_inter["agent_cpu_cores_cilium"]), 0.13)
        self.assertEqual(float(base_inter["agent_memory_mib_falco"]), 201.5)
        self.assertEqual(float(base_inter["agent_memory_mib_tetragon"]), 202.5)
        self.assertEqual(float(base_inter["node_cpu_pct_worker1"]), 25.5)
        self.assertEqual(float(base_inter["node_cpu_pct_worker2"]), 26.5)
        self.assertEqual(float(base_inter["event_rate_target"]), 2.0)
        self.assertEqual(float(base_inter["event_rate_achieved"]), 1.0)
        self.assertEqual(base_inter["events_emitted"], "2")
        self.assertEqual(base_inter["events_matched"], "")
        self.assertEqual(base_inter["event_loss_pct"], "")
        self.assertEqual(base_inter["detection_latency_p50_ms"], "")
        self.assertEqual(base_inter["detection_latency_p95_ms"], "")
        self.assertEqual(base_inter["fp_count"], "")
        self.assertEqual(base_inter["gate_status"], "valid")

        # --- base intra: missing metrics.json keeps metric cells empty ---
        self.assertEqual(base_intra["topology"], "intra-node")
        self.assertEqual(base_intra["order_in_run"], "2")
        self.assertEqual(float(base_intra["qps_target"]), 40.0)
        self.assertAlmostEqual(float(base_intra["latency_p95_ms"]), 5.0)
        self.assertEqual(base_intra["events_emitted"], "1")
        self.assertEqual(float(base_intra["event_rate_achieved"]), 0.5)
        for column in (
            "agent_cpu_cores_falco",
            "agent_cpu_cores_tetragon",
            "agent_cpu_cores_cilium",
            "agent_memory_mib_falco",
            "agent_memory_mib_tetragon",
            "node_cpu_pct_worker1",
            "node_cpu_pct_worker2",
        ):
            self.assertEqual(base_intra[column], "", column)

        # --- falco inter: invalid window, second attempt, detection metrics ---
        self.assertEqual(falco_inter["case_id"], "falco")
        self.assertEqual(falco_inter["runtime"], "falco")
        self.assertEqual(falco_inter["attempt"], "2")
        self.assertAlmostEqual(float(falco_inter["latency_p95_ms"]), 9.5)
        self.assertEqual(float(falco_inter["agent_cpu_cores_falco"]), 0.21)
        self.assertEqual(float(falco_inter["agent_memory_mib_falco"]), 222.0)
        self.assertEqual(falco_inter["events_emitted"], "2")
        self.assertEqual(float(falco_inter["event_rate_achieved"]), 1.0)
        self.assertEqual(falco_inter["events_matched"], "1")
        self.assertAlmostEqual(float(falco_inter["event_loss_pct"]), 50.0)
        self.assertAlmostEqual(float(falco_inter["detection_latency_p50_ms"]), 5.0)
        self.assertAlmostEqual(float(falco_inter["detection_latency_p95_ms"]), 5.0)
        self.assertEqual(falco_inter["fp_count"], "1")
        self.assertEqual(falco_inter["gate_status"], "invalid")
        self.assertEqual(falco_inter["notes"], "G5: first reason; G6: second reason")

        # --- sweep falco inter: two matched detections ---
        self.assertEqual(sweep_falco["case_id"], "np-falco")
        self.assertEqual(sweep_falco["network_policy"], "on")
        self.assertEqual(sweep_falco["runtime"], "falco")
        self.assertEqual(sweep_falco["block_id"], "block-001")
        self.assertEqual(float(sweep_falco["qps_target"]), 55.0)
        self.assertEqual(float(sweep_falco["event_rate_target"]), 10.0)
        self.assertEqual(sweep_falco["events_emitted"], "2")
        self.assertEqual(float(sweep_falco["event_rate_achieved"]), 1.0)
        self.assertEqual(sweep_falco["events_matched"], "2")
        self.assertAlmostEqual(float(sweep_falco["event_loss_pct"]), 0.0)
        self.assertAlmostEqual(
            float(sweep_falco["detection_latency_p50_ms"]), percentile([3.0, 4.0], 50.0)
        )
        self.assertAlmostEqual(
            float(sweep_falco["detection_latency_p95_ms"]), percentile([3.0, 4.0], 95.0)
        )
        self.assertEqual(sweep_falco["fp_count"], "0")
        self.assertEqual(sweep_falco["gate_status"], "valid")

        # --- sweep tetragon inter: no fortio/metrics/generator -> blank cells ---
        self.assertEqual(sweep_tetragon["case_id"], "np-tetragon")
        self.assertEqual(sweep_tetragon["runtime"], "tetragon")
        self.assertEqual(sweep_tetragon["gate_status"], "valid")
        for column in (
            "qps_achieved",
            "http_error_pct",
            "latency_p50_ms",
            "latency_p95_ms",
            "latency_p99_ms",
            "event_rate_achieved",
            "events_emitted",
            "events_matched",
            "event_loss_pct",
            "detection_latency_p50_ms",
            "detection_latency_p95_ms",
            "fp_count",
            "agent_cpu_cores_falco",
            "agent_memory_mib_tetragon",
            "node_cpu_pct_worker1",
        ):
            self.assertEqual(sweep_tetragon[column], "", column)
        self.assertEqual(float(sweep_tetragon["event_rate_target"]), 50.0)

    def test_events_csv_rows_order_and_filtering(self) -> None:
        self.export()
        header, rows = read_csv_rows(self.data / "processed" / "events.csv")
        self.assertEqual(tuple(header), EVENTS_COLUMNS)
        self.assertEqual(len(rows), 8)
        self.assertEqual(
            [(row["run_id"], row["window_id"], row["seq"], row["status"]) for row in rows],
            [
                ("b001-r01-base", "inter", "1", "emitted"),
                ("b001-r01-base", "inter", "2", "emitted"),
                ("b001-r01-base", "inter", "3", "failed"),
                ("b001-r01-base", "intra", "1", "emitted"),
                ("b001-r02-falco", "inter", "1", "emitted"),
                ("b001-r02-falco", "inter", "2", "emitted"),
                ("b001-r01-np-falco-r10", "inter", "1", "emitted"),
                ("b001-r01-np-falco-r10", "inter", "2", "emitted"),
            ],
        )
        first = rows[0]
        self.assertEqual(first["block_id"], "block-001")
        self.assertEqual(first["case_id"], "base")
        self.assertEqual(first["topology"], "inter-node")
        self.assertEqual(first["nonce"], "evt-b001-r01-base-inter-1")
        self.assertEqual(float(first["target_rate"]), 2.0)
        self.assertEqual(first["scheduled_ns"], str(BASE_NS))
        self.assertEqual(first["emit_before_ns"], str(BASE_NS))
        self.assertEqual(first["emit_after_ns"], str(BASE_NS + 2_000_000))
        self.assertEqual(first["node"], "worker-1")
        self.assertEqual(first["pod_ip"], "10.244.1.50")
        # Pending window, in-progress run, failed run and archived attempt are absent.
        self.assertFalse(any(row["run_id"] == "b001-r03-tetragon" for row in rows))
        self.assertFalse(any(row["run_id"] == "b001-r04-tetragon" for row in rows))
        self.assertFalse(any(row["run_id"] == "b001-r05-falco" for row in rows))
        self.assertFalse(any(row["window_id"] == "intra" and row["case_id"] == "falco" for row in rows))

    def test_detections_jsonl_rows_matching_and_raw_refs(self) -> None:
        self.export()
        records = read_jsonl(self.data / "processed" / "detections.jsonl")
        self.assertEqual(len(records), 7)
        for record in records:
            self.assertEqual(tuple(record), DETECTIONS_FIELDS)
            self.assertIsInstance(record["matched"], bool)

        falco_inter = [r for r in records if r["run_id"] == "b001-r02-falco"]
        self.assertEqual(len(falco_inter), 4)
        falco_start = BASE_NS + 20 * SECOND_NS
        falco_end = falco_start + 2 * SECOND_NS
        prefix = "raw/blocks/block-001/run-02-falco/inter/tool-events.jsonl"

        matched = falco_inter[0]
        self.assertEqual(matched["window_id"], "inter")
        self.assertEqual(matched["tool"], "falco")
        self.assertEqual(matched["rule_or_policy"], DEFAULT_FALCO_RULE)
        self.assertEqual(matched["event_ts_ns"], falco_start + 5_000_000)
        self.assertEqual(matched["matched_nonce"], "evt-b001-r02-falco-inter-1")
        self.assertTrue(matched["matched"])
        self.assertAlmostEqual(matched["latency_ms"], 5.0)
        self.assertEqual(matched["raw_ref"], f"{prefix}:2")

        # Out-of-scope rule: parsed, never matched, not counted as FP by summary.
        out_of_scope = falco_inter[1]
        self.assertEqual(out_of_scope["rule_or_policy"], "Terminal shell in container")
        self.assertFalse(out_of_scope["matched"])
        self.assertIsNone(out_of_scope["matched_nonce"])
        self.assertIsNone(out_of_scope["latency_ms"])
        self.assertEqual(out_of_scope["raw_ref"], f"{prefix}:3")

        # In-scope unknown nonce: false positive.
        false_positive = falco_inter[2]
        self.assertEqual(false_positive["rule_or_policy"], DEFAULT_FALCO_RULE)
        self.assertFalse(false_positive["matched"])
        self.assertIsNone(false_positive["matched_nonce"])
        self.assertIsNone(false_positive["latency_ms"])
        self.assertEqual(false_positive["raw_ref"], f"{prefix}:4")

        # Known nonce outside the window: unmatched.
        outside = falco_inter[3]
        self.assertEqual(outside["event_ts_ns"], falco_end + SECOND_NS)
        self.assertFalse(outside["matched"])
        self.assertIsNone(outside["matched_nonce"])
        self.assertIsNone(outside["latency_ms"])
        self.assertEqual(outside["raw_ref"], f"{prefix}:5")

        sweep_falco = [r for r in records if r["run_id"] == "b001-r01-np-falco-r10"]
        self.assertEqual(len(sweep_falco), 2)
        sweep_start = BASE_NS + 100 * SECOND_NS
        self.assertEqual(
            [r["matched_nonce"] for r in sweep_falco],
            ["evt-b001-r01-np-falco-r10-inter-1", "evt-b001-r01-np-falco-r10-inter-2"],
        )
        self.assertTrue(all(r["matched"] for r in sweep_falco))
        self.assertAlmostEqual(sweep_falco[0]["latency_ms"], 3.0)
        self.assertAlmostEqual(sweep_falco[1]["latency_ms"], 4.0)
        self.assertEqual(
            sweep_falco[0]["raw_ref"],
            "raw/sweep/block-001/run-01-np-falco-r10/inter/tool-events.jsonl:1",
        )
        self.assertEqual(
            sweep_falco[1]["raw_ref"],
            "raw/sweep/block-001/run-01-np-falco-r10/inter/tool-events.jsonl:2",
        )
        self.assertEqual(sweep_falco[1]["event_ts_ns"], sweep_start + SECOND_NS + 4_000_000)

        sweep_tetragon = [r for r in records if r["run_id"] == "b001-r02-np-tetragon-r50"]
        self.assertEqual(len(sweep_tetragon), 1)
        row = sweep_tetragon[0]
        self.assertEqual(row["tool"], "tetragon")
        self.assertEqual(row["rule_or_policy"], DEFAULT_TETRAGON_POLICY)
        self.assertEqual(row["event_ts_ns"], BASE_NS + 121 * SECOND_NS)
        self.assertFalse(row["matched"])
        self.assertIsNone(row["matched_nonce"])
        self.assertIsNone(row["latency_ms"])
        self.assertEqual(
            row["raw_ref"],
            "raw/sweep/block-001/run-02-np-tetragon-r50/inter/tool-events.jsonl:1",
        )

    def test_export_is_deterministic_idempotent_and_read_only(self) -> None:
        raw_before = snapshot_tree(self.data / "raw")
        first = self.export()
        out = self.data / "processed"
        first_bytes = snapshot_tree(out)
        second = self.export()
        self.assertEqual(second, first)
        self.assertEqual(snapshot_tree(out), first_bytes)
        self.assertEqual(snapshot_tree(self.data / "raw"), raw_before)
        self.assertFalse(any(path.suffix == ".tmp" for path in out.iterdir()))

        custom_out = self.root / "custom-out"
        custom = self.export(out_dir=custom_out)
        self.assertEqual(custom["out"], str(custom_out))
        self.assertEqual(snapshot_tree(custom_out), first_bytes)

    def test_missing_raw_tree_exports_headers_only(self) -> None:
        empty = self.root / "empty-data"
        empty.mkdir()
        summary = export_data(empty)
        out = empty / "processed"
        self.assertEqual(
            summary["counts"],
            {"blocks": 0, "runs": 0, "windows": 0, "events": 0, "detections": 0},
        )
        header, rows = read_csv_rows(out / "windows.csv")
        self.assertEqual(tuple(header), WINDOWS_COLUMNS)
        self.assertEqual(rows, [])
        events_header, event_rows = read_csv_rows(out / "events.csv")
        self.assertEqual(tuple(events_header), EVENTS_COLUMNS)
        self.assertEqual(event_rows, [])
        self.assertEqual((out / "detections.jsonl").read_text(encoding="utf-8"), "")


# --------------------------------------------------------------------------
# corrupt / malformed raw artifacts
# --------------------------------------------------------------------------
class ExportCorruptionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def assert_export_error(self, data: Path, *needles: str) -> ExportError:
        with self.assertRaises(ExportError) as ctx:
            export_data(data)
        message = str(ctx.exception)
        for needle in needles:
            self.assertIn(needle, message)
        # No partial processed outputs after a failure.
        out = data / "processed"
        self.assertFalse((out / "windows.csv").exists())
        self.assertFalse((out / "events.csv").exists())
        self.assertFalse((out / "detections.jsonl").exists())
        return ctx.exception

    def test_corrupt_json_files_raise_export_error(self) -> None:
        for key in (
            "block_json",
            "run_json",
            "window_json",
            "fortio_json",
            "metrics_json",
            "generator_jsonl",
        ):
            with self.subTest(key=key):
                data = self.root / f"case-{key}" / "data"
                paths = minimal_fixture(data)
                paths[key].write_text("{not json", encoding="utf-8")
                self.assert_export_error(data, paths[key].name)

    def test_invalid_fortio_document_raises(self) -> None:
        data = self.root / "fortio" / "data"
        paths = minimal_fixture(data)
        paths["fortio_json"].write_text(json.dumps({}), encoding="utf-8")
        self.assert_export_error(data, "invalid Fortio JSON")

    def test_invalid_metrics_shape_raises(self) -> None:
        data = self.root / "metrics" / "data"
        paths = minimal_fixture(data)
        paths["metrics_json"].write_text(json.dumps({"metrics": [1, 2]}), encoding="utf-8")
        self.assert_export_error(data, "metrics.json", "'metrics' must be a JSON object")

    def test_invalid_generator_records_raise_with_line_number(self) -> None:
        data = self.root / "emission" / "data"
        paths = minimal_fixture(data)
        # Line 1 is valid; line 2 is valid JSON but is not an emission record.
        lines = paths["generator_jsonl"].read_text(encoding="utf-8").splitlines()
        lines.append(json.dumps({"foo": "bar"}))
        paths["generator_jsonl"].write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assert_export_error(data, "generator.jsonl:2", "invalid emission record")

        data2 = self.root / "emission-json" / "data"
        paths2 = minimal_fixture(data2)
        lines2 = paths2["generator_jsonl"].read_text(encoding="utf-8").splitlines()
        lines2.insert(1, "[1, 2, 3]")
        paths2["generator_jsonl"].write_text("\n".join(lines2) + "\n", encoding="utf-8")
        self.assert_export_error(data2, "generator.jsonl:2", "record must be a JSON object")

    def test_block_without_usable_index_raises(self) -> None:
        data = self.root / "block-index" / "data"
        block = data / "raw" / "blocks" / "block-abc"
        write_json(block / "block.json", {"block_id": "block-abc"})
        self.assert_export_error(data, "missing or invalid block_index")

    def test_tool_events_non_json_and_non_utf8_lines_are_skipped(self) -> None:
        data = self.root / "tool-lenient" / "data"
        paths = minimal_fixture(data)
        good = paths["tool_events_jsonl"].read_text(encoding="utf-8").splitlines()[0]
        paths["tool_events_jsonl"].write_bytes(
            b"\xff\xfe binary garbage\n[not json\n\n" + good.encode("utf-8") + b"\n"
        )
        summary = export_data(data)
        self.assertEqual(summary["counts"]["detections"], 1)
        records = read_jsonl(data / "processed" / "detections.jsonl")
        self.assertEqual(len(records), 1)
        self.assertTrue(records[0]["matched"])
        self.assertTrue(records[0]["raw_ref"].endswith("/tool-events.jsonl:4"))

    def test_window_without_run_or_block_metadata_falls_back_to_run_and_block(self) -> None:
        data = self.root / "fallback" / "data"
        paths = minimal_fixture(data)
        window_doc = json.loads(paths["window_json"].read_text(encoding="utf-8"))
        for key in ("run_id", "case_id", "block_id"):
            window_doc.pop(key)
        paths["window_json"].write_text(json.dumps(window_doc), encoding="utf-8")
        export_data(data)
        _, rows = read_csv_rows(data / "processed" / "windows.csv")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["run_id"], "b001-r01-falco")
        self.assertEqual(rows[0]["case_id"], "falco")
        self.assertEqual(rows[0]["block_id"], "block-001")

    def test_runtime_none_ignores_tool_events_file(self) -> None:
        data = self.root / "none-runtime" / "data"
        paths = minimal_fixture(data)
        run_doc = json.loads(paths["run_json"].read_text(encoding="utf-8"))
        run_doc["runtime"] = "none"
        paths["run_json"].write_text(json.dumps(run_doc), encoding="utf-8")
        summary = export_data(data)
        self.assertEqual(summary["counts"]["detections"], 0)
        _, rows = read_csv_rows(data / "processed" / "windows.csv")
        self.assertEqual(rows[0]["events_matched"], "")
        self.assertEqual(rows[0]["fp_count"], "")


# --------------------------------------------------------------------------
# end-to-end: Runner + FakeBackend -> raw -> export
# --------------------------------------------------------------------------
class ExportFromRunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.design = load_design()

    def test_full_fake_block_exports_windows_events_and_detections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            settings = build_settings(
                self.design,
                kind="pilot",
                data_root=data,
                master_seed="export-seed",
                load_overrides={
                    "QPS_inter": 60,
                    "QPS_intra": 40,
                    "C_inter": 8,
                    "C_intra": 4,
                },
            )
            settings = replace(settings, windows=FAST_WINDOWS)
            backend = FakeBackend(self.design)
            plan = plan_main_block(
                self.design,
                block_index=1,
                master_seed=settings.master_seed,
                window_order="inter-first",
                kind="pilot",
                orchestrator_version="test-orch",
                git_commit="abc123",
                started_at_ns=1_790_500_000_000_000_000,
            )
            runner = Runner(
                self.design,
                settings,
                backend,
                data,
                clock=lambda: 1_790_500_000_000_000_000,
                sleep=lambda _seconds: None,
                git_commit="abc123",
                orchestrator_version="test-orch",
            )
            summary = runner.run_main_block(
                block_index=1, kind="pilot", window_order="inter-first"
            )
            self.assertEqual(summary["status"], "completed")

            out = root / "processed"
            exported = export_data(data, out)
            # 6 cases x 2 windows; 4 runtime cases x 2 windows = 8 runtime windows.
            self.assertEqual(exported["counts"]["blocks"], 1)
            self.assertEqual(exported["counts"]["runs"], 6)
            self.assertEqual(exported["counts"]["windows"], 12)
            self.assertEqual(exported["counts"]["events"], 12 * 5)
            self.assertEqual(exported["counts"]["detections"], 8 * 5)

            header, rows = read_csv_rows(out / "windows.csv")
            self.assertEqual(tuple(header), WINDOWS_COLUMNS)
            self.assertEqual(len(rows), 12)
            runtime_by_case = {
                case_id: self.design.case(case_id).runtime for case_id in self.design.case_ids
            }
            by_key = {(row["case_id"], row["window_id"]): row for row in rows}
            for planned in plan["runs"]:
                case_id = planned["case_id"]
                runtime = runtime_by_case[case_id]
                for window_id in ("inter", "intra"):
                    row = by_key[(case_id, window_id)]
                    self.assertEqual(row["run_id"], planned["run_id"])
                    self.assertEqual(row["gate_status"], "valid")
                    self.assertEqual(row["runtime"], runtime)
                    self.assertEqual(row["events_emitted"], "5")
                    self.assertAlmostEqual(float(row["event_rate_achieved"]), 10.0)
                    if runtime == "none":
                        self.assertEqual(row["events_matched"], "")
                        self.assertEqual(row["fp_count"], "")
                        self.assertNotEqual(row["agent_cpu_cores_falco"], "")
                    else:
                        self.assertEqual(row["events_matched"], "5")
                        self.assertAlmostEqual(float(row["event_loss_pct"]), 0.0)
                        self.assertEqual(row["fp_count"], "0")
                        self.assertAlmostEqual(float(row["detection_latency_p50_ms"]), 5.0)

            # Detection rows exist only for runtime windows.
            records = read_jsonl(out / "detections.jsonl")
            self.assertEqual(len(records), 40)
            self.assertTrue(all(r["matched"] for r in records))
            self.assertTrue(all(r["tool"] in ("falco", "tetragon") for r in records))
            self.assertTrue(
                all(r["raw_ref"].startswith("raw/blocks/block-001/run-") for r in records)
            )


if __name__ == "__main__":
    unittest.main()
