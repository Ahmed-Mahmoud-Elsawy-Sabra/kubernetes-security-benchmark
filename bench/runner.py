"""Per-run state machine and block execution (protocol §13-§14).

The runner owns the protocol state machine::

    reconcile -> snapshot -> verify_placement -> gate_pre (G1, G2, G6)
      -> validity_probes (G3, runtime cases)
      -> window_1: warm-up -> measurement -> gate_window_1 (G4, G5)
      -> quiescence -> window_2: warm-up -> measurement -> gate_window_2
      -> post_checks (G1, G6) -> collect -> done

Terminal states are ``valid``, ``invalid`` (gate failure; retried) and
``failed`` (infrastructure or orchestrator error; block aborted). All side
effects live behind the :class:`Backend` interface so the state machine can be
exercised without a cluster.

Raw artifacts are append-only: ``run.json`` is the single mutable state file
(it is rewritten atomically on every transition for resumability); window
evidence is written once. When a run is retried, the complete artifacts of the
failed attempt are moved to ``attempts/attempt-<nn>/`` and are never modified
again (protocol §14.2: invalid attempts stay archived and excluded).
"""

from __future__ import annotations

import json
import shutil
import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import __version__
from .design import plan_main_block, plan_sweep_block
from .detections import (
    ParseError,
    parse_emission_line,
    parse_falco_line,
    parse_tetragon_line,
    summarize_window_detections,
)
from .fortio import FortioParseError, parse_fortio
from .gates import (
    evaluate_g1,
    evaluate_g2,
    evaluate_g3,
    evaluate_g4,
    evaluate_g5,
    evaluate_g6,
    placement_records,
)
from .layout import block_dir, read_json, write_json, write_jsonl
from .matrix import Design
from .prometheus import build_supporting_metric_queries, build_window_metric_queries
from .settings import RETRY_BACKOFF_SECONDS, ExperimentSettings, Thresholds

RUN_IN_PROGRESS = "in_progress"
RUN_VALID = "valid"
RUN_INVALID = "invalid"
RUN_FAILED = "failed"

FAILURE_INVALID = "invalid_run"
FAILURE_INFRASTRUCTURE = "infrastructure"
FAILURE_ORCHESTRATOR = "orchestrator"
FAILURE_INTERRUPTED = "interrupted"

STATE_RECONCILE = "reconcile"
STATE_SNAPSHOT = "snapshot"
STATE_GATE_PRE = "gate_pre"
STATE_VALIDITY = "validity_probes"
STATE_WINDOW = "window"
STATE_QUIESCENCE = "quiescence"
STATE_POST = "post_checks"
STATE_COLLECT = "collect"
STATE_COOLDOWN = "cooldown"


class RunnerError(RuntimeError):
    """Raised when a block cannot proceed (configuration or orchestrator error)."""


class BackendError(RuntimeError):
    """Infrastructure failure raised by a backend (protocol §14.1)."""


@dataclass(frozen=True)
class WindowSpec:
    run_id: str
    block_id: str
    case_id: str
    window_id: str  # "inter" | "intra"
    topology: str  # "inter-node" | "intra-node"
    target_url: str
    qps_target: float
    connections: int
    event_rate_target: float
    warmup_seconds: float
    measurement_seconds: float
    order_in_run: int
    phase: str = "main"  # "main" | "sweep" | "calibration"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# Canonical window id -> (topology name, HTTP target). Shared by the runner
# and the calibration session so both address the same workloads.
TOPOLOGY_WINDOWS: dict[str, tuple[str, str]] = {
    "inter": ("inter-node", "http://web-w2.tenant-a.svc.cluster.local/"),
    "intra": ("intra-node", "http://web-w1.tenant-a.svc.cluster.local/"),
}


class Backend(ABC):
    """All cluster side effects the state machine needs.

    Implementations must raise :class:`BackendError` for infrastructure
    problems and return *evidence*, never gate verdicts.
    """

    @abstractmethod
    def reconcile_case(self, case_id: str) -> None:
        """Idempotently reconcile the cluster to the case configuration."""

    @abstractmethod
    def collect_snapshot(self, out_dir: Path, *, run_id: str, case_id: str) -> dict[str, Any]:
        """Write the §11.4 snapshot files and return the structured cluster state."""

    @abstractmethod
    def observe_cluster_state(self) -> dict[str, Any]:
        """Return the structured cluster observation used by G1 and G6."""

    @abstractmethod
    def run_connectivity_probes(self, case_id: str) -> dict[str, Any]:
        """Return raw G2 probe observations (allowed/blocked/DNS) for the case."""

    @abstractmethod
    def run_validity_probes(
        self, case_id: str, *, run_id: str, count: int, interval_s: float
    ) -> dict[str, Any]:
        """Emit tagged validity probes and return the raw tool evidence."""

    @abstractmethod
    def run_window(self, spec: WindowSpec, window_path: Path) -> dict[str, Any]:
        """Execute one warm-up + measurement window and return raw evidence."""

    @abstractmethod
    def wait_quiescence(self, *, quiescence_seconds: float, max_wait_seconds: float) -> dict[str, Any]:
        """Wait between windows and report whether resources stabilized."""

    def cooldown(self, seconds: float) -> None:
        """Optional cool-down between runs; failures are recorded, not fatal."""

    def close(self) -> None:
        """Optional cleanup hook."""


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _evaluate_extra_criteria(
    extra_criteria: Any, context: Mapping[str, Any]
) -> dict[str, dict[str, Any]]:
    """Normalize caller-supplied calibration criteria to ``{name: details}``.

    ``extra_criteria`` is either a callable receiving the window context and
    returning a mapping, or a mapping of criterion name -> callable (or a
    literal details mapping / bool). Missing ``passed`` defaults to ``False``
    so incomplete criteria fail closed.
    """
    if callable(extra_criteria):
        produced = extra_criteria(context)
    else:
        produced = {
            name: criterion(context) if callable(criterion) else criterion
            for name, criterion in extra_criteria.items()
        }
    if not isinstance(produced, Mapping):
        raise RunnerError("extra_criteria must evaluate to a mapping")
    normalized: dict[str, dict[str, Any]] = {}
    for name, entry in produced.items():
        details = dict(entry) if isinstance(entry, Mapping) else {"passed": bool(entry)}
        details.setdefault("passed", False)
        normalized[str(name)] = details
    return normalized


def collect_window_artifacts(
    spec: WindowSpec,
    evidence: Mapping[str, Any],
    window_path: Path,
    case: Any,
    *,
    thresholds: Thresholds,
    min_events: int | None = None,
    attempt: int | None = None,
    extra_criteria: Any | None = None,
) -> dict[str, Any]:
    """Persist one window's raw artifacts and evaluate G4/G5 (plus optional criteria).

    Shared by :class:`Runner` (main and sweep windows) and the calibration
    session. ``extra_criteria`` is only used by calibration: it is evaluated
    against the window context and embedded in ``window.json``; a failed
    criterion adds ``"criteria"`` to ``failed_gates`` so the window status is
    ``invalid``. Main and sweep windows pass no extra criteria, so their
    documents are unchanged.
    """
    window_path = Path(window_path)
    started_at_ns = int(evidence.get("started_at_ns") or 0)
    ended_at_ns = int(evidence.get("ended_at_ns") or 0)
    fortio_document = evidence.get("fortio_document")
    fortio_summary: dict[str, Any] | None = None
    fortio_error = evidence.get("fortio_error")
    if isinstance(fortio_document, Mapping):
        write_json(window_path / "fortio.json", fortio_document)
        try:
            fortio_summary = parse_fortio(fortio_document).to_dict()
        except (FortioParseError, ValueError) as exc:
            fortio_error = str(exc)

    generator_records = [dict(item) for item in evidence.get("generator_records") or []]
    write_jsonl(window_path / "generator.jsonl", generator_records)
    tool_events = list(evidence.get("tool_events") or [])
    if case.runtime != "none":
        write_jsonl(window_path / "tool-events.jsonl", tool_events)

    detection_summary: dict[str, Any] | None = None
    if case.runtime != "none":
        emissions = []
        for item in generator_records:
            try:
                emissions.append(parse_emission_line(json.dumps(item)))
            except (ParseError, json.JSONDecodeError, KeyError, TypeError):
                continue
        tool_records = []
        for line in tool_events:
            text = line if isinstance(line, str) else json.dumps(line)
            try:
                parsed = (
                    parse_falco_line(text)
                    if case.runtime == "falco"
                    else parse_tetragon_line(text)
                )
            except (ParseError, ValueError, TypeError):
                continue
            if parsed is not None:
                tool_records.append(parsed)
        detection_summary = summarize_window_detections(
            emissions,
            tool_records,
            window_id=spec.window_id,
            window_start_ns=started_at_ns,
            window_end_ns=ended_at_ns,
        ).to_dict()
        write_json(window_path / "detections.json", detection_summary)

    g4 = evaluate_g4(
        evidence.get("chrony") or {},
        threshold_ms=thresholds.chrony_offset_max_ms,
    )
    g5 = evaluate_g5(
        window_id=spec.window_id,
        qps_target=spec.qps_target,
        event_rate_target=spec.event_rate_target,
        measurement_seconds=spec.measurement_seconds,
        fortio=fortio_summary,
        generator_records=generator_records,
        headroom=evidence.get("headroom"),
        thresholds=thresholds,
        min_events=min_events,
    )
    failed_gates = [gate.gate for gate in (g4, g5) if not gate.passed]
    failure_reasons = [
        f"{gate.gate}: {reason}" for gate in (g4, g5) for reason in gate.reasons
    ]
    if fortio_error:
        failure_reasons.append(f"Fortio: {fortio_error}")

    emitted = [
        item
        for item in generator_records
        if str(item.get("status", "emitted")) == "emitted"
        and str(item.get("nonce", "")).startswith("evt-")
    ]

    criteria_doc: dict[str, Any] | None = None
    if extra_criteria is not None:
        context: dict[str, Any] = {
            "fortio": fortio_summary,
            "fortio_error": fortio_error,
            "headroom": evidence.get("headroom"),
            "metrics": evidence.get("metrics") or {},
            "supporting_metrics": evidence.get("supporting_metrics") or {},
            "events_emitted": len(emitted),
            "rate": spec.event_rate_target,
            "gates": {"G4": g4.to_dict(), "G5": g5.to_dict()},
            "status": RUN_VALID if not failed_gates else RUN_INVALID,
        }
        criteria_doc = _evaluate_extra_criteria(extra_criteria, context)
        for name, details in criteria_doc.items():
            if details.get("passed"):
                continue
            if "criteria" not in failed_gates:
                failed_gates.append("criteria")
            failure_reasons.append(f"criteria: {name} did not pass")

    window_doc = {
        "run_id": spec.run_id,
        "block_id": spec.block_id,
        "case_id": spec.case_id,
        "window_id": spec.window_id,
        "topology": spec.topology,
        "phase": spec.phase,
        "order_in_run": spec.order_in_run,
        "attempt": attempt,
        "target_url": spec.target_url,
        "qps_target": spec.qps_target,
        "connections": spec.connections,
        "event_rate_target": spec.event_rate_target,
        "warmup_seconds": spec.warmup_seconds,
        "measurement_seconds": spec.measurement_seconds,
        "started_at_ns": started_at_ns,
        "ended_at_ns": ended_at_ns,
        "warmup": evidence.get("warmup"),
        "fortio": fortio_summary,
        "fortio_error": fortio_error,
        "fortio_pod": evidence.get("fortio_pod"),
        "detection": detection_summary,
        "chrony": evidence.get("chrony"),
        "headroom": evidence.get("headroom"),
        "metrics": evidence.get("metrics") or {},
        "supporting_metrics": evidence.get("supporting_metrics") or {},
        "gates": {"G4": g4.to_dict(), "G5": g5.to_dict()},
        "status": RUN_VALID if not failed_gates else RUN_INVALID,
        "failed_gates": failed_gates,
        "failure_reasons": failure_reasons,
    }
    if criteria_doc is not None:
        window_doc["criteria"] = criteria_doc
    metrics_doc = {
        "run_id": spec.run_id,
        "block_id": spec.block_id,
        "case_id": spec.case_id,
        "window_id": spec.window_id,
        "topology": spec.topology,
        "phase": spec.phase,
        "attempt": attempt,
        "measurement_seconds": spec.measurement_seconds,
        "started_at_ns": started_at_ns,
        "ended_at_ns": ended_at_ns,
        "metrics_at_epoch": evidence.get("metrics_at_epoch"),
        "queries": build_window_metric_queries(spec.measurement_seconds),
        "metrics": dict(evidence.get("metrics") or {}),
        "supporting_queries": build_supporting_metric_queries(spec.measurement_seconds),
        "supporting_metrics": dict(evidence.get("supporting_metrics") or {}),
        "headroom": evidence.get("headroom"),
    }
    write_json(window_path / "metrics.json", metrics_doc)
    write_json(window_path / "window.json", window_doc)

    summary = {
        "status": window_doc["status"],
        "order_in_run": spec.order_in_run,
        "started_at_ns": started_at_ns,
        "ended_at_ns": ended_at_ns,
        "qps_target": spec.qps_target,
        "qps_achieved": None if fortio_summary is None else fortio_summary.get("actual_qps"),
        "http_error_pct": None if fortio_summary is None else fortio_summary.get("error_pct"),
        "latency_p50_ms": None if fortio_summary is None else fortio_summary.get("p50_ms"),
        "latency_p95_ms": None if fortio_summary is None else fortio_summary.get("p95_ms"),
        "latency_p99_ms": None if fortio_summary is None else fortio_summary.get("p99_ms"),
        "http_ok_requests": None if fortio_summary is None else fortio_summary.get("ok_requests"),
        "events_emitted": len(emitted),
        "event_rate_achieved": (
            None
            if spec.measurement_seconds <= 0
            else len(emitted) / spec.measurement_seconds
        ),
        "events_matched": None if detection_summary is None else detection_summary.get("matched_unique"),
        "event_loss_pct": None if detection_summary is None else detection_summary.get("loss_pct"),
        "detection_latency_p50_ms": (
            None if detection_summary is None else detection_summary.get("latency_p50_ms")
        ),
        "detection_latency_p95_ms": (
            None if detection_summary is None else detection_summary.get("latency_p95_ms")
        ),
        "fp_count": None if detection_summary is None else detection_summary.get("fp_count"),
        "failed_gates": failed_gates,
        "failure_reasons": failure_reasons,
        "gates": window_doc["gates"],
    }
    if criteria_doc is not None:
        summary["criteria"] = criteria_doc
    return summary


class Runner:
    """Execute blocks and runs for the 2x3 design."""

    def __init__(
        self,
        design: Design,
        settings: ExperimentSettings,
        backend: Backend,
        data_root: Path,
        *,
        orchestrator_version: str = __version__,
        git_commit: str = "",
        clock: Callable[[], int] = time.time_ns,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.design = design
        self.settings = settings
        self.backend = backend
        self.data_root = Path(data_root)
        self.orchestrator_version = orchestrator_version
        self.git_commit = git_commit
        self._clock = clock
        self._sleep = sleep

    # -- public ---------------------------------------------------------
    def run_main_block(self, *, block_index: int, kind: str, window_order: str) -> dict[str, Any]:
        if kind != self.settings.kind:
            raise RunnerError(
                f"settings were resolved for kind {self.settings.kind!r}, not {kind!r}"
            )
        if kind not in ("pilot", "confirmatory"):
            raise RunnerError("kind must be 'pilot' or 'confirmatory'")
        if block_index < 1:
            raise RunnerError("block index must be >= 1")
        path, plan, _ = self._prepare_block(
            block_index, kind=kind, window_order=window_order, sweep=False
        )
        return self._execute_block(path, plan)

    def run_sweep_block(self, *, block_index: int) -> dict[str, Any]:
        if self.settings.kind != "sweep":
            raise RunnerError(
                f"settings were resolved for kind {self.settings.kind!r}, not 'sweep'"
            )
        if block_index < 1:
            raise RunnerError("block index must be >= 1")
        path, plan, _ = self._prepare_block(
            block_index, kind="sweep", window_order="inter-only", sweep=True
        )
        return self._execute_block(path, plan)

    # -- block planning -------------------------------------------------
    def _prepare_block(
        self, block_index: int, *, kind: str, window_order: str, sweep: bool
    ) -> tuple[Path, dict[str, Any], bool]:
        path = block_dir(self.data_root, block_index, sweep=sweep)
        path.mkdir(parents=True, exist_ok=True)
        block_file = path / "block.json"
        expected_kind = "sweep" if sweep else kind
        if block_file.is_file():
            plan = read_json(block_file)
            if plan.get("matrix_id") != self.design.matrix_id:
                raise RunnerError(
                    f"{block_file}: matrix_id {plan.get('matrix_id')!r} does not match "
                    f"{self.design.matrix_id!r}"
                )
            if int(plan.get("block_index", -1)) != block_index:
                raise RunnerError(f"{block_file}: block_index does not match {block_index}")
            if plan.get("kind") != expected_kind:
                raise RunnerError(
                    f"{block_file}: block kind {plan.get('kind')!r} does not match {expected_kind!r}"
                )
            if str(plan.get("master_seed")) != self.settings.master_seed:
                raise RunnerError(
                    f"{block_file}: stored master_seed does not match the current manifest/CLI seed"
                )
            if not sweep:
                if plan.get("window_order") != window_order:
                    raise RunnerError(
                        f"{block_file}: stored window_order {plan.get('window_order')!r} does not "
                        f"match the requested {window_order!r}; blocks are never re-planned"
                    )
            return path, plan, False

        if sweep:
            plan = plan_sweep_block(
                self.design,
                block_index=block_index,
                master_seed=self.settings.master_seed,
                orchestrator_version=self.orchestrator_version,
                git_commit=self.git_commit,
                started_at_ns=self._clock(),
            )
        else:
            plan = plan_main_block(
                self.design,
                block_index=block_index,
                master_seed=self.settings.master_seed,
                window_order=window_order,
                kind=kind,
                orchestrator_version=self.orchestrator_version,
                git_commit=self.git_commit,
                started_at_ns=self._clock(),
            )
        write_json(block_file, plan)
        return path, plan, True

    def _load_block_state(self, path: Path, plan: Mapping[str, Any]) -> dict[str, Any]:
        state_file = path / "block-state.json"
        if state_file.is_file():
            return read_json(state_file)
        now = self._clock()
        return {
            "block_id": plan.get("block_id"),
            "block_index": plan.get("block_index"),
            "kind": plan.get("kind"),
            "matrix_id": plan.get("matrix_id"),
            "status": "in_progress",
            "started_at_ns": now,
            "updated_at_ns": now,
            "completed_at_ns": None,
            "runs": {},
        }

    def _save_block_state(self, path: Path, state: dict[str, Any]) -> None:
        state["updated_at_ns"] = self._clock()
        write_json(path / "block-state.json", state, overwrite=True)

    def _incident(self, block_path: Path, payload: Mapping[str, Any]) -> None:
        record = {"ts_ns": self._clock(), **dict(payload)}
        with (block_path / "incidents.jsonl").open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _block_summary(self, path: Path, plan: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
        runs = []
        for planned in plan.get("runs") or []:
            stored = (state.get("runs") or {}).get(planned.get("run_id")) or {}
            runs.append(
                {
                    "run_index": planned.get("run_index"),
                    "run_id": planned.get("run_id"),
                    "case_id": planned.get("case_id"),
                    "rate_exec_per_s": planned.get("rate_exec_per_s"),
                    "status": stored.get("status", "pending"),
                    "attempts_used": stored.get("attempts_used", 0),
                    "failed_gates": list(stored.get("failed_gates") or []),
                }
            )
        return {
            "block_id": plan.get("block_id"),
            "block_index": plan.get("block_index"),
            "kind": plan.get("kind"),
            "family": "sweep" if plan.get("kind") == "sweep" else "main",
            "path": str(path),
            "status": state.get("status"),
            "started_at_ns": state.get("started_at_ns"),
            "finished_at_ns": state.get("completed_at_ns"),
            "runs": runs,
        }

    def _execute_block(self, path: Path, plan: dict[str, Any]) -> dict[str, Any]:
        state = self._load_block_state(path, plan)
        if state.get("status") == "completed":
            return self._block_summary(path, plan, state)

        # A block that already failed on a run keeps that identity across
        # resumes so re-invoking the command does not append a duplicate
        # incident for the same terminal failure.
        already_failed_run = state.get("failed_run_id") if state.get("status") == "failed" else None
        state["status"] = "in_progress"
        state.setdefault("runs", {})
        self._save_block_state(path, state)

        for planned in plan.get("runs") or []:
            run_id = planned.get("run_id")
            try:
                result = self._execute_run(path, plan, planned)
            except RunnerError:
                state["status"] = "failed"
                state["failed_run_id"] = run_id
                state["completed_at_ns"] = self._clock()
                self._save_block_state(path, state)
                self._incident(
                    path,
                    {
                        "type": "block_failed",
                        "block_id": plan.get("block_id"),
                        "run_id": run_id,
                        "case_id": planned.get("case_id"),
                        "reason": "orchestrator error; see run.json",
                    },
                )
                raise
            state["runs"][run_id] = {
                "run_index": planned.get("run_index"),
                "case_id": planned.get("case_id"),
                "status": result.get("status"),
                "attempts_used": result.get("attempts_used", 0),
                "failed_gates": list(result.get("failed_gates") or []),
            }
            if result.get("status") != RUN_VALID:
                repeated = already_failed_run == run_id
                state["status"] = "failed"
                state["failed_run_id"] = run_id
                if not repeated or state.get("completed_at_ns") is None:
                    state["completed_at_ns"] = self._clock()
                self._save_block_state(path, state)
                if not repeated:
                    self._incident(
                        path,
                        {
                            "type": "block_failed",
                            "block_id": plan.get("block_id"),
                            "run_id": run_id,
                            "case_id": planned.get("case_id"),
                            "run_status": result.get("status"),
                            "failure_class": result.get("failure_class"),
                            "failed_gates": list(result.get("failed_gates") or []),
                        },
                    )
                return self._block_summary(path, plan, state)
            state["failed_run_id"] = None
            state["completed_at_ns"] = None
            already_failed_run = None
            self._save_block_state(path, state)

        state["status"] = "completed"
        state["failed_run_id"] = None
        state["completed_at_ns"] = self._clock()
        self._save_block_state(path, state)
        return self._block_summary(path, plan, state)

    # -- run execution --------------------------------------------------
    def _archive_attempt(self, run_path: Path, attempt: int) -> Path | None:
        names = ("snapshot", "inter", "intra", "validity", "run.json")
        if not any((run_path / name).exists() for name in names):
            return None
        archive = run_path / "attempts" / f"attempt-{attempt:02d}"
        archive.mkdir(parents=True, exist_ok=True)
        for name in names:
            source = run_path / name
            if not source.exists():
                continue
            target = archive / name
            if target.exists():
                raise RunnerError(f"refusing to overwrite archived evidence: {target}")
            shutil.move(str(source), str(target))
        return archive

    def _archived_attempt_numbers(self, run_path: Path) -> list[int]:
        folder = run_path / "attempts"
        if not folder.is_dir():
            return []
        numbers: list[int] = []
        for entry in folder.iterdir():
            if entry.is_dir() and entry.name.startswith("attempt-"):
                try:
                    numbers.append(int(entry.name.split("-", 1)[1]))
                except ValueError:
                    continue
        return numbers

    def _recover_attempt_history(
        self, run_path: Path
    ) -> tuple[list[dict[str, Any]], int]:
        """Rebuild attempt history when only archived attempts survive on disk.

        ``run.json`` is moved into ``attempts/attempt-<nn>/`` when an attempt is
        archived, so an interruption between archiving and the next attempt
        leaves no top-level state file. The newest archive holds the most
        complete history and the attempt number that was already consumed.
        """
        numbers = self._archived_attempt_numbers(run_path)
        if not numbers:
            return [], 0
        latest = max(numbers)
        archived_run = run_path / "attempts" / f"attempt-{latest:02d}" / "run.json"
        history: list[dict[str, Any]] = []
        if archived_run.is_file():
            try:
                payload = read_json(archived_run)
            except (OSError, ValueError):
                payload = None
            if isinstance(payload, Mapping):
                history = [
                    dict(item)
                    for item in payload.get("attempts") or []
                    if isinstance(item, Mapping)
                ]
        if not history:
            history = [self._interrupted_attempt_record(latest)]
        return history, latest

    @staticmethod
    def _interrupted_attempt_record(attempt: int) -> dict[str, Any]:
        return {
            "attempt": attempt,
            "status": RUN_FAILED,
            "failure_class": FAILURE_INTERRUPTED,
            "failed_gates": ["interrupted"],
            "failure_reasons": [
                "orchestrator stopped before this attempt completed; "
                "artifacts archived and the case retried"
            ],
            "archived_to": f"attempts/attempt-{attempt:02d}",
        }

    def _execute_run(
        self, block_path: Path, block_plan: Mapping[str, Any], planned: Mapping[str, Any]
    ) -> dict[str, Any]:
        run_path = block_path / planned["run_dir"]
        run_path.mkdir(parents=True, exist_ok=True)
        run_file = run_path / "run.json"
        max_attempts = self.settings.thresholds.max_attempts
        recovered_archive = False

        existing: dict[str, Any] | None = read_json(run_file) if run_file.is_file() else None
        if existing is not None:
            for field_name, expected in (
                ("run_id", planned.get("run_id")),
                ("case_id", planned.get("case_id")),
                ("block_id", block_plan.get("block_id")),
            ):
                if existing.get(field_name) != expected:
                    raise RunnerError(
                        f"{run_file}: stored {field_name} {existing.get(field_name)!r} does "
                        f"not match the block plan {expected!r}; refusing to reuse this directory"
                    )
            if existing.get("status") == RUN_VALID:
                return existing
            if existing.get("status") == RUN_FAILED and (
                existing.get("failure_class") != FAILURE_ORCHESTRATOR
            ):
                # Infrastructure failures are terminal for the block (replacement
                # block with a new index); an orchestrator error is halted and
                # may be resumed here after the fix.
                return existing
            if (
                existing.get("status") == RUN_INVALID
                and int(existing.get("attempts_used") or 0) >= max_attempts
            ):
                return existing
            history = [
                dict(item) for item in existing.get("attempts") or [] if isinstance(item, Mapping)
            ]
            attempts_used = int(existing.get("attempts_used") or existing.get("attempt") or 0)
            archived = self._archived_attempt_numbers(run_path)
            if existing.get("status") == RUN_INVALID:
                if attempts_used not in archived:
                    if self._archive_attempt(run_path, attempts_used) is not None:
                        recovered_archive = True
                        if history:
                            history[-1]["archived_to"] = f"attempts/attempt-{attempts_used:02d}"
            else:
                # run.json exists but the attempt ended in a crash (in_progress)
                # or an orchestrator error that is being resumed after a fix.
                interrupted = int(existing.get("attempt") or attempts_used or 1)
                if interrupted not in archived:
                    if self._archive_attempt(run_path, interrupted) is not None:
                        recovered_archive = True
                        already_recorded = (
                            bool(history) and history[-1].get("attempt") == interrupted
                        )
                        if not already_recorded:
                            history.append(self._interrupted_attempt_record(interrupted))
                attempts_used = max(attempts_used, interrupted)
        else:
            history, attempts_used = self._recover_attempt_history(run_path)
            if attempts_used > 0:
                recovered_archive = True
            leftovers = any(
                (run_path / name).exists()
                for name in ("snapshot", "inter", "intra", "validity")
            )
            if leftovers:
                interrupted = attempts_used + 1
                if self._archive_attempt(run_path, interrupted) is not None:
                    history.append(self._interrupted_attempt_record(interrupted))
                attempts_used = interrupted
                recovered_archive = True

        if attempts_used >= max_attempts:
            if existing is not None and existing.get("status") == RUN_FAILED:
                failure_class = str(existing.get("failure_class") or FAILURE_ORCHESTRATOR)
                failure_reasons = list(existing.get("failure_reasons") or [])
                failed_gates: list[str] = []
            else:
                failure_class = FAILURE_INTERRUPTED
                failure_reasons = ["retry limit exhausted after interrupted attempts"]
                failed_gates = ["interrupted"]
            record = {
                "run_id": planned.get("run_id"),
                "block_id": block_plan.get("block_id"),
                "block_index": block_plan.get("block_index"),
                "run_index": planned.get("run_index"),
                "case_id": planned.get("case_id"),
                "matrix_id": self.design.matrix_id,
                "attempt": attempts_used,
                "attempts_used": attempts_used,
                "max_attempts": max_attempts,
                "status": RUN_FAILED,
                "failure_class": failure_class,
                "failed_gates": failed_gates,
                "failure_reasons": failure_reasons,
                "attempts": history,
                "timestamps": {"started_at_ns": None, "finished_at_ns": self._clock()},
            }
            write_json(run_file, record, overwrite=True)
            return record

        if recovered_archive:
            # An archived attempt from an earlier process is being resumed;
            # wait the retry backoff before the next attempt starts.
            self._sleep(RETRY_BACKOFF_SECONDS)

        result: dict[str, Any] = {}
        while attempts_used < max_attempts:
            attempt_number = attempts_used + 1
            result = self._run_attempt(
                block_path,
                block_plan,
                planned,
                attempt=attempt_number,
                history=history,
            )
            attempt_record = {
                "attempt": attempt_number,
                "status": result.get("status"),
                "failure_class": result.get("failure_class"),
                "failed_gates": list(result.get("failed_gates") or []),
                "failure_reasons": list(result.get("failure_reasons") or []),
                "started_at_ns": (result.get("timestamps") or {}).get("started_at_ns"),
                "finished_at_ns": (result.get("timestamps") or {}).get("finished_at_ns"),
            }
            history.append(attempt_record)
            attempts_used = attempt_number
            if result.get("status") == RUN_INVALID and attempts_used < max_attempts:
                attempt_record["archived_to"] = f"attempts/attempt-{attempts_used:02d}"
            result["attempts"] = list(history)
            result["attempts_used"] = attempts_used
            write_json(run_file, result, overwrite=True)

            if result.get("status") in (RUN_VALID, RUN_FAILED):
                return result
            if attempts_used >= max_attempts:
                return result
            # The attempt was written with its archive target; move it there so
            # the next attempt starts from a clean run directory.
            self._archive_attempt(run_path, attempts_used)
            self._sleep(RETRY_BACKOFF_SECONDS)

        return result

    def _run_attempt(
        self,
        block_path: Path,
        block_plan: Mapping[str, Any],
        planned: Mapping[str, Any],
        *,
        attempt: int,
        history: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        run_path = block_path / planned["run_dir"]
        run_path.mkdir(parents=True, exist_ok=True)
        run_file = run_path / "run.json"
        case = self.design.case(planned["case_id"])
        now = self._clock()
        record: dict[str, Any] = {
            "run_id": planned.get("run_id"),
            "block_id": block_plan.get("block_id"),
            "block_index": block_plan.get("block_index"),
            "run_index": planned.get("run_index"),
            "case_id": case.id,
            "matrix_id": self.design.matrix_id,
            "network_policy": case.network_policy,
            "runtime": case.runtime,
            "rate_exec_per_s": planned.get("rate_exec_per_s"),
            "attempt": attempt,
            "attempts_used": attempt,
            "max_attempts": self.settings.thresholds.max_attempts,
            "status": RUN_IN_PROGRESS,
            "failed_gates": [],
            "failure_reasons": [],
            "failure_class": None,
            "window_order": block_plan.get("window_order"),
            "placements": [],
            "snapshot_ref": None,
            "gates": {"pre": {}, "validity_probes": None, "windows": {}, "post": {}},
            "windows": {},
            "quiescence": [],
            "state_history": [],
            "attempts": list(history),
            "timestamps": {"started_at_ns": now, "finished_at_ns": None},
            "orchestrator_version": self.orchestrator_version,
            "git_commit": self.git_commit,
            "settings": self.settings.to_dict(),
        }

        def save() -> None:
            write_json(run_file, record, overwrite=True)

        def enter(state: str) -> dict[str, Any]:
            entry = {"state": state, "started_at_ns": self._clock(), "ended_at_ns": None}
            record["state_history"].append(entry)
            save()
            return entry

        def leave(entry: dict[str, Any], status: str = "done") -> None:
            entry["ended_at_ns"] = self._clock()
            if status != "done":
                entry["status"] = status
            save()

        failures: list[str] = []
        reasons: list[str] = []
        save()

        try:
            entry = enter(STATE_RECONCILE)
            self.backend.reconcile_case(case.id)
            leave(entry)

            entry = enter(STATE_SNAPSHOT)
            snapshot_dir = run_path / "snapshot"
            state = self.backend.collect_snapshot(
                snapshot_dir, run_id=str(planned.get("run_id")), case_id=case.id
            )
            write_json(snapshot_dir / "cluster-state.json", state)
            record["snapshot_ref"] = "snapshot/cluster-state.json"
            baseline = placement_records(state)
            record["placements"] = baseline
            leave(entry)

            entry = enter(STATE_GATE_PRE)
            g1 = evaluate_g1(state)
            g2 = evaluate_g2(case, self.backend.run_connectivity_probes(case.id))
            g6 = evaluate_g6(case, state)
            pre_gates = [g1, g2, g6]
            record["gates"]["pre"] = {gate.gate: gate.to_dict() for gate in pre_gates}
            leave(entry, status="fail" if any(not gate.passed for gate in pre_gates) else "done")
            for gate in pre_gates:
                if not gate.passed:
                    failures.append(gate.gate)
                    reasons.extend(f"{gate.gate}: {reason}" for reason in gate.reasons)

            if not failures and case.runtime != "none":
                entry = enter(STATE_VALIDITY)
                validity = self.backend.run_validity_probes(
                    case.id,
                    run_id=str(planned.get("run_id")),
                    count=self.settings.thresholds.validity_probe_count,
                    interval_s=1.0 / self.settings.thresholds.validity_probe_rate_per_s,
                )
                validity_dir = run_path / "validity"
                write_json(validity_dir / "validity.json", validity)
                g3 = evaluate_g3(
                    case,
                    validity,
                    run_id=str(planned.get("run_id")),
                    thresholds=self.settings.thresholds,
                )
                record["gates"]["validity_probes"] = g3.to_dict()
                leave(entry, status="fail" if not g3.passed else "done")
                if not g3.passed:
                    failures.append(g3.gate)
                    reasons.extend(f"{g3.gate}: {reason}" for reason in g3.reasons)

            if not failures:
                window_ids = self._window_sequence(block_plan)
                for position, window_id in enumerate(window_ids, start=1):
                    spec = self._window_spec(planned, case, block_plan, window_id, position)
                    window_path = run_path / window_id
                    window_path.mkdir(parents=True, exist_ok=True)
                    entry = enter(f"{STATE_WINDOW}_{window_id}")
                    evidence = self.backend.run_window(spec, window_path)
                    summary = self._collect_window(record, spec, evidence, window_path, case)
                    record["windows"][window_id] = summary
                    record["gates"]["windows"][window_id] = summary["gates"]
                    leave(entry, status="done" if summary["status"] == RUN_VALID else "fail")
                    if summary["status"] != RUN_VALID:
                        failures.extend(summary["failed_gates"])
                        reasons.extend(summary["failure_reasons"])
                        break
                    if position < len(window_ids):
                        entry = enter(STATE_QUIESCENCE)
                        quiescence = self.backend.wait_quiescence(
                            quiescence_seconds=self.settings.windows.quiescence_seconds,
                            max_wait_seconds=self.settings.windows.quiescence_max_wait_seconds,
                        )
                        record["quiescence"].append(
                            {"between": [window_id, window_ids[position]], **dict(quiescence)}
                        )
                        leave(entry, status="done" if quiescence.get("stabilized") else "fail")
                        if not quiescence.get("stabilized"):
                            failures.append("quiescence")
                            reasons.append(
                                "quiescence: "
                                + str(
                                    quiescence.get("reason")
                                    or "resources did not return to the pre-window baseline"
                                )
                            )
                            break

            if not failures:
                entry = enter(STATE_POST)
                post_state = self.backend.observe_cluster_state()
                write_json(run_path / "snapshot" / "cluster-state-post.json", post_state)
                post_gates = [
                    evaluate_g1(post_state, baseline=baseline),
                    evaluate_g6(case, post_state),
                ]
                record["gates"]["post"] = {gate.gate: gate.to_dict() for gate in post_gates}
                leave(
                    entry,
                    status="fail" if any(not gate.passed for gate in post_gates) else "done",
                )
                for gate in post_gates:
                    if not gate.passed:
                        failures.append(gate.gate)
                        reasons.extend(f"{gate.gate} (post): {reason}" for reason in gate.reasons)

            entry = enter(STATE_COLLECT)
            leave(entry)
        except BackendError as exc:
            record["status"] = RUN_FAILED
            record["failure_class"] = FAILURE_INFRASTRUCTURE
            record["failure_reasons"] = [f"infrastructure: {exc}"]
            record["failed_gates"] = []
            record["timestamps"]["finished_at_ns"] = self._clock()
            save()
            return record
        except Exception as exc:  # orchestrator/script error: halt, do not auto-continue
            record["status"] = RUN_FAILED
            record["failure_class"] = FAILURE_ORCHESTRATOR
            record["failure_reasons"] = [f"orchestrator: {type(exc).__name__}: {exc}"]
            record["failed_gates"] = []
            record["timestamps"]["finished_at_ns"] = self._clock()
            record["attempts"] = list(history) + [
                {
                    "attempt": attempt,
                    "status": RUN_FAILED,
                    "failure_class": FAILURE_ORCHESTRATOR,
                    "failed_gates": [],
                    "failure_reasons": record["failure_reasons"],
                    "started_at_ns": record["timestamps"]["started_at_ns"],
                    "finished_at_ns": record["timestamps"]["finished_at_ns"],
                }
            ]
            save()
            raise RunnerError(
                f"{planned.get('run_id')}: orchestrator error: {type(exc).__name__}: {exc}"
            ) from exc

        record["failed_gates"] = failures
        record["failure_reasons"] = reasons
        record["status"] = RUN_INVALID if failures else RUN_VALID
        record["failure_class"] = FAILURE_INVALID if failures else None
        record["timestamps"]["finished_at_ns"] = self._clock()

        entry = enter(STATE_COOLDOWN)
        try:
            self.backend.cooldown(self.settings.windows.cooldown_seconds)
            leave(entry)
        except BackendError as exc:
            entry["detail"] = f"cooldown failed (recorded, not fatal): {exc}"
            leave(entry, status="warning")
        save()
        return record

    # -- windows --------------------------------------------------------
    def _window_sequence(self, block_plan: Mapping[str, Any]) -> list[str]:
        order = block_plan.get("window_order")
        if order == "inter-first":
            return ["inter", "intra"]
        if order == "intra-first":
            return ["intra", "inter"]
        if order == "inter-only":
            return ["inter"]
        raise RunnerError(f"unknown window_order in block.json: {order!r}")

    def _window_spec(
        self,
        planned: Mapping[str, Any],
        case: Any,
        block_plan: Mapping[str, Any],
        window_id: str,
        order_in_run: int,
    ) -> WindowSpec:
        sweep = block_plan.get("kind") == "sweep"
        if window_id not in TOPOLOGY_WINDOWS:
            raise RunnerError(f"unknown window_id: {window_id!r}")
        topology, target = TOPOLOGY_WINDOWS[window_id]
        if window_id == "inter":
            qps = self.settings.loads.qps_inter
            connections = self.settings.loads.connections_inter
        else:
            qps = self.settings.loads.qps_intra
            connections = self.settings.loads.connections_intra

        if sweep:
            rate = planned.get("rate_exec_per_s")
            if rate is None:
                raise RunnerError(f"sweep run {planned.get('run_id')!r} has no rate_exec_per_s")
            rate = float(rate)
            warmup = self.settings.windows.sweep_warmup_seconds
            measurement = self.settings.windows.sweep_measurement_seconds(rate)
            phase = "sweep"
        else:
            rate = self.settings.loads.r_ref_exec_per_s
            warmup = self.settings.windows.warmup_seconds
            measurement = self.settings.windows.measurement_seconds
            phase = "main"

        return WindowSpec(
            run_id=str(planned.get("run_id")),
            block_id=str(block_plan.get("block_id")),
            case_id=case.id,
            window_id=window_id,
            topology=topology,
            target_url=target,
            qps_target=qps,
            connections=connections,
            event_rate_target=rate,
            warmup_seconds=warmup,
            measurement_seconds=measurement,
            order_in_run=order_in_run,
            phase=phase,
        )

    def _collect_window(
        self,
        record: dict[str, Any],
        spec: WindowSpec,
        evidence: Mapping[str, Any],
        window_path: Path,
        case: Any,
    ) -> dict[str, Any]:
        return collect_window_artifacts(
            spec,
            evidence,
            window_path,
            case,
            thresholds=self.settings.thresholds,
            min_events=(
                self.settings.windows.sweep_min_events if spec.phase == "sweep" else None
            ),
            attempt=record.get("attempt"),
        )
