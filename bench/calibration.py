"""QPS calibration on the base case (protocol §5).

The calibration session determines ``QPS_max`` for one topology by running an
explicit, strictly increasing ladder of offered QPS levels against the
calibrated case and keeping the contiguous passing prefix:

* HTTP error rate strictly below
  ``qps_calibration.calibration_checks.error_rate_pct_lt``;
* no saturation knee: p95 <= ``saturation_knee_p95_ratio_max`` x the previous
  level's p95 (the first level is exempt);
* Fortio client CPU at or below ``fortio_headroom.cpu_limit_pct_max`` of its
  limit with at most ``throttled_periods_max`` throttled periods;
* worker-1 CPU at or below ``worker1_cpu_pct_max``.

The chosen level is repeated ``replicate_windows`` times; the p95 coefficient
of variation (sample standard deviation, ``ddof=1``) must stay at or below
``replicate_p95_cv_pct_max``. ``QPS = round_half_up(factor * QPS_max,
round_to_rps)`` and must be positive.

Every level and replicate is a real window executed through the backend with
the same warm-up/measurement structure as a main run, archived under
``data/raw/calibration/cal-<topology>-<UTC stamp>/``. A passing session writes
``manifest-fragment.json`` (loads to copy into
``data/metadata/experiment-manifest.json``); a failed session writes only
``calibration.json`` with the reasons. This module never edits the matrix or
the manifest.
"""

from __future__ import annotations

import math
import statistics
import time
from dataclasses import asdict, dataclass
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .gates import evaluate_g1, evaluate_g2, evaluate_g6, placement_records
from .layout import calibration_session_dir, write_json
from .matrix import Design
from .runner import (
    RUN_VALID,
    TOPOLOGY_WINDOWS,
    Backend,
    BackendError,
    WindowSpec,
    collect_window_artifacts,
)
from .settings import Thresholds, WindowSettings, resolve_thresholds, resolve_windows

MIN_LADDER_LEVELS = 8


class CalibrationError(ValueError):
    """Raised when calibration input or matrix configuration is invalid."""


@dataclass(frozen=True)
class CalibrationConfig:
    """Everything one calibration session needs, resolved from the matrix."""

    matrix_id: str
    topology: str  # "inter" | "intra"
    case_id: str
    connections: int
    ladder: tuple[float, ...]
    event_rate_target: float
    windows: WindowSettings
    thresholds: Thresholds
    factor: float
    round_to_rps: float
    error_rate_pct_lt: float
    saturation_knee_p95_ratio_max: float
    replicate_windows: int
    replicate_p95_cv_pct_max: float
    worker1_cpu_pct_max: float
    data_root: Path

    @property
    def kind(self) -> str:
        return "calibration"

    @property
    def window_id(self) -> str:
        return self.topology

    @property
    def topology_name(self) -> str:
        return TOPOLOGY_WINDOWS[self.topology][0]

    @property
    def target_url(self) -> str:
        return TOPOLOGY_WINDOWS[self.topology][1]

    def to_dict(self) -> dict[str, Any]:
        return {
            "matrix_id": self.matrix_id,
            "kind": self.kind,
            "topology": self.topology,
            "window_id": self.window_id,
            "topology_name": self.topology_name,
            "target_url": self.target_url,
            "case_id": self.case_id,
            "connections": self.connections,
            "ladder": list(self.ladder),
            "event_rate_target": self.event_rate_target,
            "windows": asdict(self.windows),
            "thresholds": asdict(self.thresholds),
            "factor": self.factor,
            "round_to_rps": self.round_to_rps,
            "error_rate_pct_lt": self.error_rate_pct_lt,
            "saturation_knee_p95_ratio_max": self.saturation_knee_p95_ratio_max,
            "replicate_windows": self.replicate_windows,
            "replicate_p95_cv_pct_max": self.replicate_p95_cv_pct_max,
            "worker1_cpu_pct_max": self.worker1_cpu_pct_max,
        }


# --------------------------------------------------------------------------
# input validation
# --------------------------------------------------------------------------
def parse_ladder(text: str | Sequence[Any]) -> tuple[float, ...]:
    """Parse ``--ladder``: >= 8 positive finite, strictly increasing levels."""
    if isinstance(text, str):
        parts = [part.strip() for part in text.split(",")]
    else:
        parts = [str(part).strip() for part in text]
    if not parts or any(part == "" for part in parts):
        raise CalibrationError("--ladder must be a comma-separated list of QPS levels")
    values: list[float] = []
    for part in parts:
        try:
            number = float(part)
        except (TypeError, ValueError) as exc:
            raise CalibrationError(f"--ladder level {part!r} is not a number") from exc
        if not math.isfinite(number) or number <= 0:
            raise CalibrationError(f"--ladder level {part!r} must be a positive finite QPS")
        values.append(number)
    if len(values) < MIN_LADDER_LEVELS:
        raise CalibrationError(
            f"--ladder needs at least {MIN_LADDER_LEVELS} levels, got {len(values)}"
        )
    for previous, current in zip(values, values[1:]):
        if current <= previous:
            raise CalibrationError("--ladder levels must be strictly increasing")
    return tuple(values)


def _matrix_number(mapping: Mapping[str, Any], key: str, name: str) -> float:
    value = mapping.get(key)
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise CalibrationError(f"{name} must be a number, got {value!r}") from exc
    if not math.isfinite(number):
        raise CalibrationError(f"{name} must be finite, got {value!r}")
    return number


def _matrix_positive_int(mapping: Mapping[str, Any], key: str, name: str) -> int:
    value = mapping.get(key)
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise CalibrationError(f"{name} must be an integer, got {value!r}") from exc
    if number < 1:
        raise CalibrationError(f"{name} must be >= 1, got {value!r}")
    return number


def build_calibration_config(
    design: Design,
    *,
    topology: str,
    connections: Any,
    ladder: str | Sequence[Any],
    data_root: Path,
) -> CalibrationConfig:
    """Validate CLI input against the matrix and build a calibration config."""
    if topology not in TOPOLOGY_WINDOWS:
        raise CalibrationError("--topology must be 'inter' or 'intra'")

    try:
        numeric_connections = float(connections)
    except (TypeError, ValueError) as exc:
        raise CalibrationError(f"--connections must be a positive integer, got {connections!r}") from exc
    if isinstance(connections, bool) or not numeric_connections.is_integer() or numeric_connections < 1:
        raise CalibrationError(f"--connections must be a positive integer, got {connections!r}")

    levels = parse_ladder(ladder)

    calibration = design.raw.get("qps_calibration") or {}
    checks = calibration.get("calibration_checks") or {}
    reference = design.raw.get("runtime_reference_stream") or {}

    case_id = calibration.get("calibrated_case")
    if case_id not in design.case_ids:
        raise CalibrationError(
            f"qps_calibration.calibrated_case {case_id!r} is not a case of the matrix"
        )
    case = design.case(str(case_id))
    if case.runtime != "none" or case.network_policy != "off":
        raise CalibrationError(
            "qps_calibration.calibrated_case must be the baseline case "
            f"(runtime none, NetworkPolicy off), got {case.id!r}"
        )

    factor = _matrix_number(calibration, "factor", "qps_calibration.factor")
    if not 0 < factor <= 1:
        raise CalibrationError(f"qps_calibration.factor must be in (0, 1], got {factor!r}")
    round_to_rps = _matrix_number(checks, "round_to_rps", "qps_calibration.calibration_checks.round_to_rps")
    if round_to_rps <= 0:
        raise CalibrationError("qps_calibration.calibration_checks.round_to_rps must be positive")

    event_rate = _matrix_number(
        reference, "rate_exec_per_s", "runtime_reference_stream.rate_exec_per_s"
    )
    windows = resolve_windows(design)
    thresholds = resolve_thresholds(design)
    return CalibrationConfig(
        matrix_id=design.matrix_id,
        topology=topology,
        case_id=case.id,
        connections=int(numeric_connections),
        ladder=levels,
        event_rate_target=event_rate,
        windows=windows,
        thresholds=thresholds,
        factor=factor,
        round_to_rps=round_to_rps,
        error_rate_pct_lt=_matrix_number(
            checks, "error_rate_pct_lt", "qps_calibration.calibration_checks.error_rate_pct_lt"
        ),
        saturation_knee_p95_ratio_max=_matrix_number(
            checks,
            "saturation_knee_p95_ratio_max",
            "qps_calibration.calibration_checks.saturation_knee_p95_ratio_max",
        ),
        replicate_windows=_matrix_positive_int(
            checks, "replicate_windows", "qps_calibration.calibration_checks.replicate_windows"
        ),
        replicate_p95_cv_pct_max=_matrix_number(
            checks,
            "replicate_p95_cv_pct_max",
            "qps_calibration.calibration_checks.replicate_p95_cv_pct_max",
        ),
        worker1_cpu_pct_max=_matrix_number(
            calibration, "worker1_cpu_pct_max", "qps_calibration.worker1_cpu_pct_max"
        ),
        data_root=Path(data_root),
    )


# --------------------------------------------------------------------------
# pure evaluation
# --------------------------------------------------------------------------
def round_half_up(value: float, step: float) -> float:
    """Round ``value`` to the nearest multiple of ``step`` with half-up ties."""
    if step <= 0 or not math.isfinite(step):
        raise CalibrationError(f"rounding step must be positive and finite, got {step!r}")
    units = (Decimal(str(value)) / Decimal(str(step))).quantize(
        Decimal("1"), rounding=ROUND_HALF_UP
    )
    return float(units * Decimal(str(step)))


def _as_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _static_criteria(config: CalibrationConfig, context: Mapping[str, Any]) -> dict[str, Any]:
    fortio = context.get("fortio") or {}
    headroom = context.get("headroom") or {}
    metrics = context.get("metrics") or {}
    criteria: dict[str, Any] = {}

    error_pct = _as_float(fortio.get("error_pct"))
    criteria["error_rate_pct"] = {
        "value": error_pct,
        "max_exclusive": config.error_rate_pct_lt,
        "passed": error_pct is not None and error_pct < config.error_rate_pct_lt,
    }

    cores = _as_float(headroom.get("fortio_cpu_cores"))
    limit = _as_float(headroom.get("fortio_cpu_limit_cores"))
    cpu_pct: float | None = None
    if cores is not None and limit is not None and limit > 0:
        cpu_pct = 100.0 * cores / limit
    max_cpu_pct = config.thresholds.fortio_cpu_limit_pct_max
    criteria["fortio_cpu_limit_pct"] = {
        "value": cpu_pct,
        "max": max_cpu_pct,
        "passed": cpu_pct is not None and cpu_pct <= max_cpu_pct,
    }

    throttled = _as_int(headroom.get("fortio_throttled_periods"))
    max_throttled = config.thresholds.fortio_throttled_periods_max
    criteria["fortio_throttled_periods"] = {
        "value": throttled,
        "max": max_throttled,
        "passed": throttled is not None and throttled <= max_throttled,
    }

    worker_cpu = _as_float(metrics.get("node_cpu_pct_worker1"))
    criteria["worker1_cpu_pct"] = {
        "value": worker_cpu,
        "max": config.worker1_cpu_pct_max,
        "passed": worker_cpu is not None and worker_cpu <= config.worker1_cpu_pct_max,
    }
    return criteria


def _knee_criterion(
    config: CalibrationConfig, context: Mapping[str, Any], previous_p95_ms: float | None
) -> dict[str, Any]:
    fortio = context.get("fortio") or {}
    p95 = _as_float(fortio.get("p95_ms"))
    if previous_p95_ms is None:
        return {"value": p95, "previous": None, "exempt": True, "passed": p95 is not None}
    limit = config.saturation_knee_p95_ratio_max * previous_p95_ms
    return {
        "value": p95,
        "previous": previous_p95_ms,
        "max": limit,
        "passed": p95 is not None and p95 <= limit,
    }


def static_criteria(config: CalibrationConfig) -> Callable[[Mapping[str, Any]], dict[str, Any]]:
    """Criteria for replicate windows (no saturation knee)."""

    def evaluate(context: Mapping[str, Any]) -> dict[str, Any]:
        return _static_criteria(config, context)

    return evaluate


def level_criteria(
    config: CalibrationConfig, previous_p95_ms: float | None
) -> Callable[[Mapping[str, Any]], dict[str, Any]]:
    """Criteria for one ladder level, including the knee against the previous level."""

    def evaluate(context: Mapping[str, Any]) -> dict[str, Any]:
        criteria = _static_criteria(config, context)
        criteria["saturation_knee_p95"] = _knee_criterion(config, context, previous_p95_ms)
        return criteria

    return evaluate


def _cv_pct(values: Sequence[float]) -> float | None:
    """Sample coefficient of variation in percent (stdev with ddof=1)."""
    if len(values) < 2:
        return None
    mean = statistics.fmean(values)
    if mean <= 0:
        return None
    return 100.0 * statistics.stdev(values) / mean


# --------------------------------------------------------------------------
# session
# --------------------------------------------------------------------------
def _window_spec(
    config: CalibrationConfig, *, session_id: str, run_id: str, qps: float
) -> WindowSpec:
    topology_name, target_url = TOPOLOGY_WINDOWS[config.topology]
    return WindowSpec(
        run_id=run_id,
        block_id=session_id,
        case_id=config.case_id,
        window_id=config.topology,
        topology=topology_name,
        target_url=target_url,
        qps_target=qps,
        connections=config.connections,
        event_rate_target=config.event_rate_target,
        warmup_seconds=config.windows.warmup_seconds,
        measurement_seconds=config.windows.measurement_seconds,
        order_in_run=1,
        phase="calibration",
    )


def _window_record(relative: str, summary: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "path": relative,
        "status": summary.get("status"),
        "passed": summary.get("status") == RUN_VALID,
        "qps_target": summary.get("qps_target"),
        "qps_achieved": summary.get("qps_achieved"),
        "http_error_pct": summary.get("http_error_pct"),
        "latency_p50_ms": summary.get("latency_p50_ms"),
        "latency_p95_ms": summary.get("latency_p95_ms"),
        "latency_p99_ms": summary.get("latency_p99_ms"),
        "failed_gates": list(summary.get("failed_gates") or []),
        "failure_reasons": list(summary.get("failure_reasons") or []),
        "criteria": summary.get("criteria"),
    }


def _manifest_fragment(config: CalibrationConfig, report: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "matrix_id": config.matrix_id,
        "loads": {
            f"QPS_{config.topology}": report["qps"],
            f"C_{config.topology}": config.connections,
        },
        "calibration": {
            "session_id": report["session_id"],
            "case_id": config.case_id,
            "topology": config.topology,
            "topology_name": report["topology_name"],
            "qps_max_rps": report["qps_max"],
            "factor": config.factor,
            "qps_rps": report["qps"],
            "connections": config.connections,
            "replicate_windows": config.replicate_windows,
            "replicate_p95_cv_pct": report["replicate_p95_cv_pct"],
        },
    }


def run_calibration_session(
    design: Design,
    config: CalibrationConfig,
    backend: Backend,
    *,
    clock: Callable[[], int] = time.time_ns,
) -> dict[str, Any]:
    """Run one calibration session and write its artifacts (never raises for backend errors)."""
    session_dir = calibration_session_dir(config.data_root, config.topology)
    session_id = session_dir.name
    case = design.case(config.case_id)
    report: dict[str, Any] = {
        "session_id": session_id,
        "session_dir": str(session_dir),
        "kind": config.kind,
        "matrix_id": config.matrix_id,
        "case_id": config.case_id,
        "topology": config.topology,
        "topology_name": config.topology_name,
        "target_url": config.target_url,
        "connections": config.connections,
        "ladder": list(config.ladder),
        "config": config.to_dict(),
        "started_at_ns": clock(),
        "finished_at_ns": None,
        "gates": {"pre": {}},
        "quiescence": [],
        "levels": [],
        "replicates": [],
        "qps_max": None,
        "ladder_exhausted": False,
        "replicate_p95_cv_pct": None,
        "qps": None,
        "status": "failed",
        "passed": False,
        "failure_reasons": [],
    }

    def finish() -> dict[str, Any]:
        report["finished_at_ns"] = clock()
        if report["passed"]:
            write_json(session_dir / "manifest-fragment.json", _manifest_fragment(config, report))
        write_json(session_dir / "calibration.json", report)
        return report

    def record_quiescence(previous: str, current: str) -> bool:
        result = backend.wait_quiescence(
            quiescence_seconds=config.windows.quiescence_seconds,
            max_wait_seconds=config.windows.quiescence_max_wait_seconds,
        )
        report["quiescence"].append({"between": [previous, current], **dict(result)})
        if not result.get("stabilized"):
            report["failure_reasons"].append(
                "quiescence: "
                + str(
                    result.get("reason")
                    or "resources did not return to the pre-window baseline"
                )
            )
            return False
        return True

    def record_window_failure(relative: str, summary: Mapping[str, Any]) -> None:
        gates = ", ".join(summary.get("failed_gates") or []) or "unknown"
        report["failure_reasons"].append(f"{relative}: window failed ({gates})")
        report["failure_reasons"].extend(
            f"{relative}: {reason}" for reason in summary.get("failure_reasons") or []
        )

    def run_windows() -> None:
        previous_key: str | None = None
        previous_p95: float | None = None
        qps_max: float | None = None
        for index, level in enumerate(config.ladder, start=1):
            relative = f"ladder/level-{index:02d}"
            if previous_key is not None and not record_quiescence(previous_key, relative):
                return
            level_dir = session_dir / relative
            level_dir.mkdir(parents=True, exist_ok=True)
            spec = _window_spec(
                config, session_id=session_id, run_id=f"{session_id}-level-{index:02d}", qps=level
            )
            evidence = backend.run_window(spec, level_dir)
            summary = collect_window_artifacts(
                spec,
                evidence,
                level_dir,
                case,
                thresholds=config.thresholds,
                extra_criteria=level_criteria(config, previous_p95),
            )
            report["levels"].append(_window_record(relative, summary))
            previous_key = relative
            if summary["status"] != RUN_VALID:
                record_window_failure(relative, summary)
                return
            qps_max = level
            report["qps_max"] = qps_max
            previous_p95 = _as_float(summary.get("latency_p95_ms"))

        if qps_max is None:  # pragma: no cover - the first level always sets it on pass
            return
        if qps_max == config.ladder[-1]:
            report["ladder_exhausted"] = True

        p95_values: list[float] = []
        for index in range(1, config.replicate_windows + 1):
            relative = f"replicates/replicate-{index:02d}"
            if not record_quiescence(previous_key or "", relative):
                return
            replicate_dir = session_dir / relative
            replicate_dir.mkdir(parents=True, exist_ok=True)
            spec = _window_spec(
                config,
                session_id=session_id,
                run_id=f"{session_id}-replicate-{index:02d}",
                qps=qps_max,
            )
            evidence = backend.run_window(spec, replicate_dir)
            summary = collect_window_artifacts(
                spec,
                evidence,
                replicate_dir,
                case,
                thresholds=config.thresholds,
                extra_criteria=static_criteria(config),
            )
            report["replicates"].append(_window_record(relative, summary))
            previous_key = relative
            if summary["status"] != RUN_VALID:
                record_window_failure(relative, summary)
                return
            p95 = _as_float(summary.get("latency_p95_ms"))
            if p95 is None:
                report["failure_reasons"].append(f"{relative}: p95 latency is missing")
                return
            p95_values.append(p95)

        cv = _cv_pct(p95_values)
        report["replicate_p95_cv_pct"] = cv
        if cv is None:
            report["failure_reasons"].append("replicate p95 CV is undefined")
            return
        if cv > config.replicate_p95_cv_pct_max:
            report["failure_reasons"].append(
                f"replicate p95 CV {cv:.3f}% exceeds {config.replicate_p95_cv_pct_max:g}%"
            )
            return

        qps = round_half_up(config.factor * qps_max, config.round_to_rps)
        report["qps"] = qps
        if qps <= 0:
            report["failure_reasons"].append("rounded QPS is not positive")
            return
        report["passed"] = True
        report["status"] = "passed"

    try:
        backend.reconcile_case(case.id)
        snapshot_dir = session_dir / "snapshot"
        state = backend.collect_snapshot(snapshot_dir, run_id=session_id, case_id=case.id)
        write_json(snapshot_dir / "cluster-state.json", state)
        pre_gates = [
            evaluate_g1(state),
            evaluate_g2(case, backend.run_connectivity_probes(case.id)),
            evaluate_g6(case, state),
        ]
        report["gates"]["pre"] = {gate.gate: gate.to_dict() for gate in pre_gates}
        if all(gate.passed for gate in pre_gates):
            run_windows()
        else:
            for gate in pre_gates:
                if not gate.passed:
                    report["failure_reasons"].extend(
                        f"{gate.gate}: {reason}" for reason in gate.reasons
                    )
    except (BackendError, OSError) as exc:
        report["failure_reasons"].append(f"backend error: {exc}")
    return finish()
