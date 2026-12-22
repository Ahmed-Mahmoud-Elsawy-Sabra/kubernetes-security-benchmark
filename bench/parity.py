"""Falco/Tetragon parity session (protocol §7.3).

A parity session runs on one runtime-case configuration with **no HTTP load**:
the probe generator emits 100 tagged validity probes at 1/s, and the session
verifies that each probe produced exactly one correctly attributed record in
the configured runtime tool's output.

The evaluator is pure and strict: every emitted record must be an emitted
probe with a 1-based ``seq``, a nonce ``valid-<run_id>-<seq>`` and a recorded
``emit_before_ns``; every expected nonce must appear in exactly one in-scope
tool record; out-of-scope records carrying an expected nonce count as
misattributed; unparseable tool lines fail the session. Matching latencies are
summarized (min/mean/p50/p95/max).

Results are archived under ``data/raw/parity/parity-<case>-<UTC stamp>/`` as
protocol validation, never as study results.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from statistics import fmean
from typing import Any, Callable, Mapping, Sequence

from .gates import _parse_tool_events, evaluate_g1, evaluate_g2, evaluate_g6, placement_records
from .layout import parity_session_dir, write_json, write_jsonl
from .matrix import Design
from .runner import Backend, BackendError
from .stats import percentile

PARITY_PROBE_COUNT = 100
PARITY_INTERVAL_S = 1.0


class ParityError(ValueError):
    """Raised when parity input or matrix configuration is invalid."""


@dataclass(frozen=True)
class ParityConfig:
    """Everything one parity session needs, resolved from the matrix."""

    matrix_id: str
    case_id: str
    tool: str
    data_root: Path
    probe_count: int = PARITY_PROBE_COUNT
    interval_s: float = PARITY_INTERVAL_S

    @property
    def kind(self) -> str:
        return "parity"

    def to_dict(self) -> dict[str, Any]:
        return {
            "matrix_id": self.matrix_id,
            "kind": self.kind,
            "case_id": self.case_id,
            "tool": self.tool,
            "probe_count": self.probe_count,
            "interval_s": self.interval_s,
        }


def build_parity_config(design: Design, *, case_id: str | None, data_root: Path) -> ParityConfig:
    """Require an explicit runtime case (``base``/``np`` are rejected)."""
    runtime_cases = ", ".join(design.runtime_case_ids)
    if case_id in (None, ""):
        raise ParityError(f"parity-test requires --case with a runtime case ({runtime_cases})")
    if case_id not in design.runtime_case_ids:
        raise ParityError(
            f"parity-test requires a runtime case ({runtime_cases}), got {case_id!r}"
        )
    case = design.case(case_id)
    return ParityConfig(
        matrix_id=design.matrix_id,
        case_id=case.id,
        tool=case.runtime,
        data_root=Path(data_root),
    )


# --------------------------------------------------------------------------
# pure evaluation
# --------------------------------------------------------------------------
def _preview(items: Sequence[Any], limit: int = 5) -> str:
    values = [str(item) for item in items]
    text = ", ".join(values[:limit])
    return text + (" ..." if len(values) > limit else "")


def evaluate_parity(
    design: Design,
    case_id: str,
    validity: Mapping[str, Any],
    *,
    run_id: str,
    expected_count: int = PARITY_PROBE_COUNT,
) -> dict[str, Any]:
    """Check one validity run: exactly one correctly attributed tool record per probe."""
    reasons: list[str] = []
    report: dict[str, Any] = {
        "case_id": case_id,
        "run_id": run_id,
        "expected": expected_count,
        "tool": None,
        "tool_healthy": None,
        "tool_errors": [],
        "emitted": 0,
        "attributed": 0,
        "missing_emissions": [],
        "missing_nonces": [],
        "duplicates": [],
        "misattributed": [],
        "unexpected_nonces": [],
        "rejected_emissions": [],
        "parse_errors": 0,
        "latency_ms": None,
        "passed": False,
        "reasons": reasons,
    }

    try:
        case = design.case(case_id)
    except KeyError:
        reasons.append(f"unknown case id: {case_id!r}")
        return report
    if case.runtime == "none":
        reasons.append(f"parity requires a runtime case, got {case_id!r}")
        return report

    tool = str(validity.get("tool") or "")
    report["tool"] = tool or None
    if tool != case.runtime:
        reasons.append(f"validity evidence is for tool {tool!r}, case runtime is {case.runtime!r}")
    healthy = validity.get("tool_healthy")
    report["tool_healthy"] = healthy
    if healthy is None:
        reasons.append("runtime tool health was not recorded")
    elif not healthy:
        reasons.append("runtime tool pods are not healthy")
    tool_errors = [str(error) for error in validity.get("tool_errors") or []]
    report["tool_errors"] = tool_errors
    for error in tool_errors:
        reasons.append(f"runtime tool error: {error}")

    expected_nonces = [f"valid-{run_id}-{seq}" for seq in range(1, expected_count + 1)]
    expected_set = set(expected_nonces)

    # -- generator emission log ---------------------------------------
    emissions: dict[str, Mapping[str, Any]] = {}
    seen_seqs: dict[int, int] = {}
    for index, record in enumerate(validity.get("emitted") or [], start=1):
        if not isinstance(record, Mapping):
            report["rejected_emissions"].append(
                {"index": index, "reason": "record is not an object"}
            )
            continue
        status = str(record.get("status", "emitted"))
        nonce = str(record.get("nonce", ""))
        try:
            seq = int(record.get("seq"))
        except (TypeError, ValueError):
            seq = None
        rejection = None
        if status != "emitted":
            rejection = f"status is {status!r}"
        elif record.get("emit_before_ns") is None:
            rejection = "emit_before_ns is missing"
        elif seq is None:
            rejection = "seq is missing or not an integer"
        elif nonce == "":
            rejection = "nonce is missing"
        if rejection is not None:
            report["rejected_emissions"].append(
                {"index": index, "seq": seq, "nonce": nonce or None, "reason": rejection}
            )
            continue
        if nonce != f"valid-{run_id}-{seq}":
            report["rejected_emissions"].append(
                {
                    "index": index,
                    "seq": seq,
                    "nonce": nonce,
                    "reason": "nonce does not match seq",
                }
            )
            continue
        if seq in seen_seqs:
            reasons.append(f"duplicate emitted seq {seq}")
            report["rejected_emissions"].append(
                {"index": index, "seq": seq, "nonce": nonce, "reason": "duplicate seq"}
            )
            continue
        if nonce in emissions:
            reasons.append(f"duplicate emitted nonce {nonce}")
            report["rejected_emissions"].append(
                {"index": index, "seq": seq, "nonce": nonce, "reason": "duplicate nonce"}
            )
            continue
        seen_seqs[seq] = index
        emissions[nonce] = record
    report["emitted"] = len(emissions)

    expected_seqs = set(range(1, expected_count + 1))
    observed_seqs = set(seen_seqs)
    missing_seqs = sorted(expected_seqs - observed_seqs)
    extra_seqs = sorted(observed_seqs - expected_seqs)
    if missing_seqs:
        reasons.append(f"missing emitted seq(s): {_preview(missing_seqs)}")
    if extra_seqs:
        reasons.append(f"unexpected emitted seq(s): {_preview(extra_seqs)}")

    missing_emissions = [nonce for nonce in expected_nonces if nonce not in emissions]
    report["missing_emissions"] = missing_emissions
    if missing_emissions:
        reasons.append(f"missing emitted nonce(s): {_preview(missing_emissions)}")
    unexpected_emissions = sorted(nonce for nonce in emissions if nonce not in expected_set)
    if unexpected_emissions:
        reasons.append(f"unexpected emitted nonce(s): {_preview(unexpected_emissions)}")

    # -- tool records --------------------------------------------------
    records, parse_errors = _parse_tool_events(case.runtime, list(validity.get("tool_events") or []))
    report["parse_errors"] = parse_errors
    if parse_errors:
        reasons.append(f"{parse_errors} tool record(s) could not be parsed")

    in_scope = [record for record in records if record.in_scope]
    out_of_scope = [record for record in records if not record.in_scope]

    by_nonce: dict[str, list[Any]] = {}
    for record in in_scope:
        if record.nonce:
            by_nonce.setdefault(record.nonce, []).append(record)

    duplicates = sorted(
        nonce for nonce, items in by_nonce.items() if nonce in expected_set and len(items) > 1
    )
    report["duplicates"] = duplicates
    if duplicates:
        reasons.append(f"duplicate tool record(s) for nonce(s): {_preview(duplicates)}")

    misattributed = sorted(
        {str(record.nonce) for record in out_of_scope if record.nonce in expected_set}
    )
    report["misattributed"] = misattributed
    if misattributed:
        reasons.append(f"expected nonce(s) attributed to out-of-scope records: {_preview(misattributed)}")

    prefix = f"valid-{run_id}-"
    unexpected_nonces = sorted(
        nonce for nonce in by_nonce if nonce not in expected_set and nonce.startswith(prefix)
    )
    report["unexpected_nonces"] = unexpected_nonces
    if unexpected_nonces:
        reasons.append(f"unexpected tool nonce(s): {_preview(unexpected_nonces)}")

    attributed = [
        nonce
        for nonce in expected_nonces
        if nonce in emissions and len(by_nonce.get(nonce, [])) == 1
    ]
    report["attributed"] = len(attributed)
    missing_nonces = [nonce for nonce in expected_nonces if nonce not in by_nonce]
    report["missing_nonces"] = missing_nonces
    if missing_nonces:
        reasons.append(f"nonce(s) not attributed by the tool: {_preview(missing_nonces)}")

    latencies: list[float] = []
    for nonce in attributed:
        record = by_nonce[nonce][0]
        emission = emissions[nonce]
        latencies.append((record.timestamp_ns - int(emission["emit_before_ns"])) / 1_000_000.0)
    if latencies:
        report["latency_ms"] = {
            "min": min(latencies),
            "mean": fmean(latencies),
            "p50": percentile(latencies, 50.0),
            "p95": percentile(latencies, 95.0),
            "max": max(latencies),
        }

    report["passed"] = not reasons
    return report


# --------------------------------------------------------------------------
# session
# --------------------------------------------------------------------------
def run_parity_session(
    design: Design,
    config: ParityConfig,
    backend: Backend,
    *,
    clock: Callable[[], int] = time.time_ns,
) -> dict[str, Any]:
    """Run one parity session and write its artifacts (never raises for backend errors)."""
    session_dir = parity_session_dir(config.data_root, config.case_id)
    session_id = session_dir.name
    case = design.case(config.case_id)
    report: dict[str, Any] = {
        "session_id": session_id,
        "session_dir": str(session_dir),
        "kind": config.kind,
        "matrix_id": config.matrix_id,
        "case_id": config.case_id,
        "tool": config.tool,
        "probe_count": config.probe_count,
        "interval_s": config.interval_s,
        "config": config.to_dict(),
        "started_at_ns": clock(),
        "finished_at_ns": None,
        "gates": {"pre": {}, "post": {}},
        "artifacts": {},
        "evaluation": None,
        "status": "failed",
        "passed": False,
        "failure_reasons": [],
    }

    try:
        backend.reconcile_case(case.id)
        snapshot_dir = session_dir / "snapshot"
        state = backend.collect_snapshot(snapshot_dir, run_id=session_id, case_id=case.id)
        write_json(snapshot_dir / "cluster-state.json", state)
        baseline = placement_records(state)
        pre_gates = [
            evaluate_g1(state),
            evaluate_g2(case, backend.run_connectivity_probes(case.id)),
            evaluate_g6(case, state),
        ]
        report["gates"]["pre"] = {gate.gate: gate.to_dict() for gate in pre_gates}
        if not all(gate.passed for gate in pre_gates):
            for gate in pre_gates:
                if not gate.passed:
                    report["failure_reasons"].extend(
                        f"{gate.gate}: {reason}" for reason in gate.reasons
                    )
        else:
            validity = backend.run_validity_probes(
                case.id,
                run_id=session_id,
                count=config.probe_count,
                interval_s=config.interval_s,
            )
            validity_dir = session_dir / "validity"
            write_json(validity_dir / "validity.json", validity)
            write_jsonl(validity_dir / "generator.jsonl", list(validity.get("emitted") or []))
            write_jsonl(validity_dir / "tool-events.jsonl", list(validity.get("tool_events") or []))
            report["artifacts"] = {
                "snapshot": "snapshot/cluster-state.json",
                "validity": "validity/validity.json",
                "generator": "validity/generator.jsonl",
                "tool_events": "validity/tool-events.jsonl",
                "snapshot_post": "snapshot/cluster-state-post.json",
            }

            evaluation = evaluate_parity(
                design,
                case.id,
                validity,
                run_id=session_id,
                expected_count=config.probe_count,
            )
            report["evaluation"] = evaluation

            post_state = backend.observe_cluster_state()
            write_json(snapshot_dir / "cluster-state-post.json", post_state)
            post_gates = [
                evaluate_g1(post_state, baseline=baseline),
                evaluate_g6(case, post_state),
            ]
            report["gates"]["post"] = {gate.gate: gate.to_dict() for gate in post_gates}
            for gate in post_gates:
                if not gate.passed:
                    report["failure_reasons"].extend(
                        f"{gate.gate} (post): {reason}" for reason in gate.reasons
                    )
            if evaluation["passed"] and all(gate.passed for gate in post_gates):
                report["passed"] = True
                report["status"] = "passed"
            else:
                for reason in evaluation["reasons"]:
                    report["failure_reasons"].append(f"parity: {reason}")
    except (BackendError, OSError) as exc:
        report["failure_reasons"].append(f"backend error: {exc}")

    report["finished_at_ns"] = clock()
    write_json(session_dir / "parity.json", report)
    return report
