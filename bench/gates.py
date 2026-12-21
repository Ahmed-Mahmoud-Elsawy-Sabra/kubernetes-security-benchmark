"""Automated validity gates G1-G6 (protocol §10).

Every gate is a pure function over recorded evidence. The backend collects the
evidence (cluster state, probe results, chrony offsets, Fortio output, generator
emissions, resource metrics); this module only decides whether the evidence
matches the preregistered requirement. Keeping the decision pure makes the
gates unit-testable without a cluster and makes "no hidden decisions"
(protocol §13.3) auditable: a gate cannot depend on anything that is not in the
``run.json`` evidence.

Gate failure policy: any failed applicable gate makes the run ``invalid``; the
run is archived and retried under protocol §14. Missing evidence is a failure,
never a pass.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .detections import (
    DEFAULT_SCOPE_BINARY,
    DEFAULT_TETRAGON_POLICY,
    ParseError,
    parse_falco_line,
    parse_tetragon_line,
)
from .matrix import Case
from .settings import (
    EXPECTED_DEPLOYMENTS,
    EXPECTED_SERVICES,
    NETWORK_POLICY_SET,
    ORCHESTRATOR_NODES,
    PLACEMENT_PLAN,
    TENANT_NAMESPACES,
    Placement,
    Thresholds,
)


@dataclass(frozen=True)
class GateResult:
    gate: str
    applicable: bool
    passed: bool | None
    reasons: tuple[str, ...]
    evidence: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "applicable": self.applicable,
            "passed": self.passed,
            "reasons": list(self.reasons),
            "evidence": dict(self.evidence),
        }


def _gate(gate: str, reasons: Sequence[str], evidence: Mapping[str, Any]) -> GateResult:
    unique: list[str] = []
    for reason in reasons:
        if reason not in unique:
            unique.append(reason)
    return GateResult(
        gate=gate,
        applicable=True,
        passed=not unique,
        reasons=tuple(unique),
        evidence=dict(evidence),
    )


def _not_applicable(gate: str, note: str, evidence: Mapping[str, Any] | None = None) -> GateResult:
    payload = dict(evidence or {})
    payload.setdefault("note", note)
    return GateResult(gate=gate, applicable=False, passed=None, reasons=(), evidence=payload)


# --------------------------------------------------------------------------
# G1 Readiness & placement
# --------------------------------------------------------------------------
def placement_records(
    state: Mapping[str, Any], plan: Sequence[Placement] = PLACEMENT_PLAN
) -> list[dict[str, Any]]:
    """Extract the recorded placement fields for every planned workload pod."""
    pods = list(state.get("pods") or [])
    records: list[dict[str, Any]] = []
    for planned in plan:
        matches = [
            pod
            for pod in pods
            if pod.get("namespace") == planned.namespace and pod.get("app") == planned.app
        ]
        record: dict[str, Any] = {
            "namespace": planned.namespace,
            "app": planned.app,
            "workload": planned.workload or planned.app,
            "planned_node": planned.node,
            "present": bool(matches),
            "pod": None,
            "node": None,
            "pod_ip": None,
            "phase": None,
            "ready": None,
            "restart_count": None,
            "image": None,
            "container_id": None,
            "start_time": None,
        }
        if matches:
            pod = matches[0]
            record.update(
                {
                    "pod": pod.get("name"),
                    "node": pod.get("node"),
                    "pod_ip": pod.get("pod_ip"),
                    "phase": pod.get("phase"),
                    "ready": pod.get("ready"),
                    "restart_count": pod.get("restart_count"),
                    "image": pod.get("image"),
                    "container_id": pod.get("container_id"),
                    "start_time": pod.get("start_time"),
                }
            )
        records.append(record)
    return records


def evaluate_g1(
    state: Mapping[str, Any],
    *,
    baseline: Sequence[Mapping[str, Any]] | None = None,
    plan: Sequence[Placement] = PLACEMENT_PLAN,
    nodes: Sequence[str] = ORCHESTRATOR_NODES,
) -> GateResult:
    """Nodes Ready, expected pods Running/Ready on their planned node, stable."""
    reasons: list[str] = []
    evidence: dict[str, Any] = {"nodes": [], "placements": [], "baseline_checked": bool(baseline)}

    observed_nodes = {node.get("name"): node for node in state.get("nodes") or []}
    for name in nodes:
        node = observed_nodes.get(name)
        if node is None:
            reasons.append(f"node {name} is missing from the cluster")
            continue
        if not node.get("ready"):
            reasons.append(f"node {name} is not Ready")
            continue
        evidence["nodes"].append({"name": name, "ready": True})

    pods = list(state.get("pods") or [])
    records = placement_records(state, plan)
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for record, planned in zip(records, plan):
        key = (planned.namespace, planned.app)
        matches = [
            pod
            for pod in pods
            if pod.get("namespace") == planned.namespace and pod.get("app") == planned.app
        ]
        if not matches:
            reasons.append(f"pod {planned.namespace}/{planned.app} is missing")
        elif len(matches) > 1:
            reasons.append(
                f"expected exactly one pod for {planned.namespace}/{planned.app}, found {len(matches)}"
            )
        else:
            pod = matches[0]
            if pod.get("phase") != "Running":
                reasons.append(
                    f"pod {planned.namespace}/{planned.app} phase is {pod.get('phase')!r}, expected 'Running'"
                )
            if not pod.get("ready"):
                reasons.append(f"pod {planned.namespace}/{planned.app} is not Ready")
            if not pod.get("pod_ip"):
                reasons.append(f"pod {planned.namespace}/{planned.app} has no recorded pod IP")
            if pod.get("node") != planned.node:
                reasons.append(
                    f"pod {planned.namespace}/{planned.app} is on {pod.get('node')!r}, "
                    f"planned {planned.node!r}"
                )
        by_key[key] = record

    endpoints = state.get("endpoints") or {}
    for namespace, service in EXPECTED_SERVICES:
        record = by_key.get((namespace, service))
        if not record or not record.get("present"):
            continue  # missing pod already reported
        addresses = list(endpoints.get(f"{namespace}/{service}") or [])
        pod_ip = record.get("pod_ip")
        if not addresses:
            reasons.append(f"Service {namespace}/{service} has no endpoints")
        elif pod_ip not in addresses:
            reasons.append(
                f"Service {namespace}/{service} endpoints {addresses} do not contain pod IP {pod_ip!r}"
            )

    if baseline is not None:
        baseline_by_key = {
            (record.get("namespace"), record.get("app")): record for record in baseline
        }
        for record in records:
            key = (record.get("namespace"), record.get("app"))
            if not record.get("present"):
                continue
            previous = baseline_by_key.get(key)
            if previous is None:
                reasons.append(
                    f"placement for {key[0]}/{key[1]} was not in the pre-run snapshot"
                )
                continue
            for field_name, label in (
                ("pod", "pod name"),
                ("node", "node"),
                ("pod_ip", "pod IP"),
                ("container_id", "container ID"),
                ("restart_count", "restart count"),
            ):
                if record.get(field_name) != previous.get(field_name):
                    reasons.append(
                        f"{key[0]}/{key[1]} {label} changed during the run "
                        f"({previous.get(field_name)!r} -> {record.get(field_name)!r})"
                    )

    evidence["placements"] = records
    return _gate("G1", reasons, evidence)


# --------------------------------------------------------------------------
# G2 Connectivity
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class ProbeSpec:
    id: str
    category: str  # "in-tenant" | "cross-tenant"
    src: str
    dst: str


# Explicit probe matrix; candidate per docs/migration-plan.md (F3), frozen in
# pre-registration v1. In-tenant paths must always succeed; cross-tenant paths
# must be blocked exactly when the NetworkPolicy factor is "on".
G2_PROBES: tuple[ProbeSpec, ...] = (
    ProbeSpec("in-tenant-fortio-web-w1", "in-tenant", "tenant-a/fortio-client", "tenant-a/web-w1"),
    ProbeSpec("in-tenant-fortio-web-w2", "in-tenant", "tenant-a/fortio-client", "tenant-a/web-w2"),
    ProbeSpec("in-tenant-tenant-b-web", "in-tenant", "tenant-b/test-client", "tenant-b/web"),
    ProbeSpec("in-tenant-tenant-c-web", "in-tenant", "tenant-c/test-client", "tenant-c/web"),
    ProbeSpec("cross-tenant-b-to-web-w2", "cross-tenant", "tenant-b/test-client", "tenant-a/web-w2"),
    ProbeSpec("cross-tenant-c-to-web-w2", "cross-tenant", "tenant-c/test-client", "tenant-a/web-w2"),
)

G2_DNS_CLIENTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("tenant-a/fortio-client", ("web-w1", "web-w2")),
    ("tenant-b/test-client", ("web",)),
    ("tenant-c/test-client", ("web",)),
)

_ALLOWED = "allowed"
_BLOCKED_OUTCOMES = frozenset({"blocked", "connection_refused", "timeout"})


def evaluate_g2(case: Case, evidence: Mapping[str, Any]) -> GateResult:
    """Probe pattern matches the case exactly; DNS resolves from every client."""
    reasons: list[str] = []
    observed = {
        str(probe.get("id")): str(probe.get("observed", "")).strip().lower()
        for probe in evidence.get("probes") or []
    }
    rows: list[dict[str, Any]] = []
    for spec in G2_PROBES:
        expected = _ALLOWED
        if spec.category == "cross-tenant" and case.network_policy == "on":
            expected = "blocked"
        actual = observed.get(spec.id)
        if actual is None:
            reasons.append(f"probe {spec.id} is missing from the G2 evidence")
            rows.append({"id": spec.id, "expected": expected, "observed": None, "passed": False})
            continue
        if expected == _ALLOWED:
            passed = actual == _ALLOWED
        else:
            passed = actual in _BLOCKED_OUTCOMES
        if not passed:
            reasons.append(
                f"probe {spec.id} ({spec.src} -> {spec.dst}) expected {expected}, observed {actual!r}"
            )
        rows.append(
            {
                "id": spec.id,
                "category": spec.category,
                "src": spec.src,
                "dst": spec.dst,
                "expected": expected,
                "observed": actual,
                "passed": passed,
            }
        )

    dns_rows: list[dict[str, Any]] = []
    dns = evidence.get("dns") or {}
    for client, targets in G2_DNS_CLIENTS:
        record = dns.get(client)
        if not isinstance(record, Mapping):
            reasons.append(f"DNS probe for {client} is missing")
            dns_rows.append({"client": client, "resolved": None, "passed": False})
            continue
        resolved = bool(record.get("resolved"))
        if not resolved:
            error = record.get("error") or "resolution failed"
            reasons.append(f"DNS resolution failed from {client}: {error}")
        dns_rows.append(
            {
                "client": client,
                "targets": list(targets),
                "resolved": resolved,
                "passed": resolved,
            }
        )

    return _gate("G2", reasons, {"case_id": case.id, "network_policy": case.network_policy, "probes": rows, "dns": dns_rows})


# --------------------------------------------------------------------------
# G3 Detection path
# --------------------------------------------------------------------------
def _parse_tool_events(tool: str, lines: Sequence[Any]) -> tuple[list[Any], int]:
    records: list[Any] = []
    errors = 0
    for line in lines:
        text = json.dumps(line) if isinstance(line, Mapping) else str(line)
        try:
            if tool == "falco":
                record = parse_falco_line(text)
            elif tool == "tetragon":
                record = parse_tetragon_line(text, scope_binary=DEFAULT_SCOPE_BINARY)
            else:
                raise ValueError(f"unknown runtime tool: {tool!r}")
        except (ParseError, ValueError, TypeError):
            errors += 1
            continue
        if record is not None:
            records.append(record)
    return records, errors


def evaluate_g3(
    case: Case,
    validity: Mapping[str, Any],
    *,
    run_id: str,
    thresholds: Thresholds,
) -> GateResult:
    """Tagged validity probes are attributed exactly once; tool pods are healthy."""
    if case.runtime == "none":
        return _not_applicable(
            "G3",
            "non-runtime case; runtime-tool absence is verified by G6",
            {"case_id": case.id, "runtime": case.runtime},
        )

    reasons: list[str] = []
    tool = str(validity.get("tool") or case.runtime)
    if tool != case.runtime:
        reasons.append(f"validity evidence is for tool {tool!r}, case runtime is {case.runtime!r}")
    tool_healthy = validity.get("tool_healthy")
    if tool_healthy is None:
        reasons.append("runtime tool health was not recorded")
    elif not tool_healthy:
        reasons.append("runtime tool pods are not healthy")
    for error in validity.get("tool_errors") or []:
        reasons.append(f"runtime tool error: {error}")

    emitted = [
        record
        for record in validity.get("emitted") or []
        if record.get("status", "emitted") == "emitted" and record.get("emit_before_ns") is not None
    ]
    expected_prefix = f"valid-{run_id}-"
    for record in emitted:
        if not str(record.get("nonce", "")).startswith(expected_prefix):
            reasons.append(
                f"validity probe nonce {record.get('nonce')!r} does not follow valid-<run_id>-<seq>"
            )
    if not emitted:
        reasons.append("no validity probes were emitted")

    records, parse_errors = _parse_tool_events(tool, list(validity.get("tool_events") or []))
    in_scope = [record for record in records if record.in_scope]
    emitted_nonces = {str(record.get("nonce")) for record in emitted}
    matched_records = [record for record in in_scope if record.nonce in emitted_nonces]
    matched_nonces = {record.nonce for record in matched_records}
    duplicates = max(0, len(matched_records) - len(matched_nonces))
    if duplicates:
        reasons.append(f"{duplicates} duplicate tool record(s) for the same validity nonce")

    fraction = 0.0 if not emitted_nonces else len(matched_nonces) / len(emitted_nonces)
    if emitted_nonces and fraction < thresholds.validity_probe_required_fraction:
        missing = sorted(emitted_nonces - matched_nonces)
        preview = ", ".join(missing[:5]) + (" ..." if len(missing) > 5 else "")
        reasons.append(
            f"validity attribution {len(matched_nonces)}/{len(emitted_nonces)} "
            f"({fraction:.1%}) is below the required "
            f"{thresholds.validity_probe_required_fraction:.0%}; missing: {preview}"
        )

    return _gate(
        "G3",
        reasons,
        {
            "case_id": case.id,
            "tool": tool,
            "tool_healthy": tool_healthy,
            "emitted": len(emitted_nonces),
            "matched_unique": len(matched_nonces),
            "attributed_fraction": fraction,
            "duplicate_matches": duplicates,
            "out_of_scope_records": len(records) - len(in_scope),
            "parse_errors": parse_errors,
        },
    )


# --------------------------------------------------------------------------
# G4 Time sync
# --------------------------------------------------------------------------
def evaluate_g4(
    chrony: Mapping[str, Any],
    *,
    threshold_ms: float,
    nodes: Sequence[str] = ORCHESTRATOR_NODES,
) -> GateResult:
    """Every node's chrony offset is within threshold at window start and end."""
    reasons: list[str] = []
    evidence: dict[str, Any] = {"threshold_ms": threshold_ms, "offsets": {}}
    for phase in ("start", "end"):
        values = chrony.get(phase) if isinstance(chrony, Mapping) else None
        if not isinstance(values, Mapping):
            reasons.append(f"chrony offsets are missing at {phase} of the window")
            continue
        recorded: dict[str, float] = {}
        for node in nodes:
            value = values.get(node)
            if value is None:
                reasons.append(f"chrony offset for {node} is missing at {phase}")
                continue
            try:
                offset = float(value)
            except (TypeError, ValueError):
                reasons.append(f"chrony offset for {node} at {phase} is not numeric: {value!r}")
                continue
            if not math.isfinite(offset):
                reasons.append(f"chrony offset for {node} at {phase} is not finite: {value!r}")
                continue
            recorded[node] = offset
            if abs(offset) > threshold_ms:
                reasons.append(
                    f"{node} chrony offset at {phase} is {offset:.3f} ms, above {threshold_ms:g} ms"
                )
        evidence["offsets"][phase] = recorded
    return _gate("G4", reasons, evidence)


# --------------------------------------------------------------------------
# G5 Offered load
# --------------------------------------------------------------------------
def _deviation_pct(value: float, target: float) -> float:
    return abs(value - target) / target * 100.0


_DEVIATION_EPSILON = 1e-9


def _within_tolerance(value: float, target: float, tolerance_pct: float) -> tuple[float, bool]:
    deviation = _deviation_pct(value, target)
    return deviation, deviation <= tolerance_pct + _DEVIATION_EPSILON


def evaluate_g5(
    *,
    window_id: str,
    qps_target: float,
    event_rate_target: float,
    measurement_seconds: float,
    fortio: Mapping[str, Any] | None,
    generator_records: Sequence[Mapping[str, Any]],
    headroom: Mapping[str, Any] | None,
    thresholds: Thresholds,
    min_events: int | None = None,
) -> GateResult:
    """Achieved HTTP QPS and event rate within tolerance; clients not saturated."""
    reasons: list[str] = []
    evidence: dict[str, Any] = {
        "window_id": window_id,
        "qps_target": qps_target,
        "event_rate_target": event_rate_target,
        "measurement_seconds": measurement_seconds,
        "load_tolerance_pct": thresholds.load_tolerance_pct,
    }

    if qps_target <= 0:
        reasons.append(f"QPS target for window {window_id!r} is not positive")
    if event_rate_target <= 0:
        reasons.append(f"event-rate target for window {window_id!r} is not positive")
    if measurement_seconds <= 0:
        reasons.append(f"measurement duration for window {window_id!r} is not positive")

    if fortio is None:
        reasons.append("no Fortio result was recorded for the window")
    else:
        actual_qps = float(fortio.get("actual_qps") or 0.0)
        evidence["qps_achieved"] = actual_qps
        evidence["http_ok_requests"] = int(fortio.get("ok_requests") or 0)
        evidence["http_error_pct"] = float(fortio.get("error_pct") or 0.0)
        if qps_target > 0:
            deviation, within = _within_tolerance(actual_qps, qps_target, thresholds.load_tolerance_pct)
            evidence["qps_deviation_pct"] = deviation
            if not within:
                reasons.append(
                    f"achieved HTTP QPS {actual_qps:.3f} deviates {deviation:.2f}% from target "
                    f"{qps_target:g} (tolerance ±{thresholds.load_tolerance_pct:g}%)"
                )
        if int(fortio.get("ok_requests") or 0) <= 0:
            reasons.append("zero successful HTTP requests in the measurement window")

    emitted = [
        record
        for record in generator_records
        if str(record.get("status", "emitted")) == "emitted"
        and str(record.get("nonce", "")).startswith("evt-")
    ]
    evidence["events_emitted"] = len(emitted)
    if measurement_seconds > 0:
        achieved_rate = len(emitted) / measurement_seconds
        evidence["event_rate_achieved"] = achieved_rate
        if event_rate_target > 0:
            deviation, within = _within_tolerance(
                achieved_rate, event_rate_target, thresholds.load_tolerance_pct
            )
            evidence["event_rate_deviation_pct"] = deviation
            if not within:
                reasons.append(
                    f"achieved event rate {achieved_rate:.3f}/s deviates {deviation:.2f}% from target "
                    f"{event_rate_target:g}/s (tolerance ±{thresholds.load_tolerance_pct:g}%)"
                )
    if min_events is not None and len(emitted) < min_events:
        reasons.append(f"only {len(emitted)} events were emitted; at least {min_events} are required")

    if not isinstance(headroom, Mapping):
        reasons.append("client headroom metrics were not recorded")
    else:
        fortio_cores = headroom.get("fortio_cpu_cores")
        fortio_limit = headroom.get("fortio_cpu_limit_cores")
        throttled = headroom.get("fortio_throttled_periods")
        generator_cores = headroom.get("generator_cpu_cores")
        generator_limit = headroom.get("generator_cpu_limit_cores")
        if None in (fortio_cores, fortio_limit, throttled):
            reasons.append("Fortio CPU/throttling headroom evidence is incomplete")
        else:
            fortio_pct = 100.0 * float(fortio_cores) / float(fortio_limit) if float(fortio_limit) > 0 else math.inf
            evidence["fortio_cpu_limit_pct"] = fortio_pct
            evidence["fortio_throttled_periods"] = int(throttled)
            if fortio_pct > thresholds.fortio_cpu_limit_pct_max:
                reasons.append(
                    f"Fortio client used {fortio_pct:.1f}% of its CPU limit, above "
                    f"{thresholds.fortio_cpu_limit_pct_max:g}%"
                )
            if int(throttled) > thresholds.fortio_throttled_periods_max:
                reasons.append(
                    f"Fortio client was throttled in {int(throttled)} period(s), above "
                    f"{thresholds.fortio_throttled_periods_max}"
                )
        if None in (generator_cores, generator_limit):
            reasons.append("generator CPU headroom evidence is incomplete")
        else:
            generator_pct = (
                100.0 * float(generator_cores) / float(generator_limit)
                if float(generator_limit) > 0
                else math.inf
            )
            evidence["generator_cpu_limit_pct"] = generator_pct
            if generator_pct > thresholds.generator_cpu_limit_pct_max:
                reasons.append(
                    f"probe generator used {generator_pct:.1f}% of its CPU limit, above "
                    f"{thresholds.generator_cpu_limit_pct_max:g}%"
                )

    return _gate("G5", reasons, evidence)


# --------------------------------------------------------------------------
# G6 Configuration
# --------------------------------------------------------------------------
def _daemonset(state: Mapping[str, Any], namespace: str, name: str) -> Mapping[str, Any] | None:
    for daemonset in state.get("daemonsets") or []:
        if daemonset.get("namespace") == namespace and daemonset.get("name") == name:
            return daemonset
    return None


def _release(state: Mapping[str, Any], name: str, namespace: str) -> Mapping[str, Any] | None:
    for release in state.get("helm_releases") or []:
        if release.get("name") == name and release.get("namespace") == namespace:
            return release
    return None


def evaluate_g6(
    case: Case,
    state: Mapping[str, Any],
    *,
    policy_set: Sequence[str] = NETWORK_POLICY_SET,
    namespaces: Sequence[str] = TENANT_NAMESPACES,
    expected_deployments: Sequence[tuple[str, str]] = EXPECTED_DEPLOYMENTS,
    expected_services: Sequence[tuple[str, str]] = EXPECTED_SERVICES,
    tetragon_policy: str = DEFAULT_TETRAGON_POLICY,
) -> GateResult:
    """Recorded cluster state matches the intended case exactly."""
    reasons: list[str] = []
    evidence: dict[str, Any] = {"case_id": case.id}

    observed_policies = state.get("network_policies")
    if not isinstance(observed_policies, Mapping):
        reasons.append("NetworkPolicy state was not recorded")
        observed_policies = {}
    expected_names = set(policy_set) if case.network_policy == "on" else set()
    evidence["network_policy_expected"] = sorted(expected_names)
    policy_rows: dict[str, Any] = {}
    for namespace in namespaces:
        observed = set(observed_policies.get(namespace) or [])
        policy_rows[namespace] = {"observed": sorted(observed), "expected": sorted(expected_names)}
        missing = expected_names - observed
        extra = observed - expected_names
        if missing:
            reasons.append(f"NetworkPolicies missing in {namespace}: {', '.join(sorted(missing))}")
        if extra:
            reasons.append(f"unexpected NetworkPolicies in {namespace}: {', '.join(sorted(extra))}")
    evidence["network_policies"] = policy_rows

    deployments = {
        (item.get("namespace"), item.get("name")) for item in state.get("deployments") or []
    }
    missing_deployments = [
        f"{namespace}/{name}" for namespace, name in expected_deployments if (namespace, name) not in deployments
    ]
    if missing_deployments:
        reasons.append(f"expected Deployments are missing: {', '.join(missing_deployments)}")
    evidence["expected_deployments"] = [f"{namespace}/{name}" for namespace, name in expected_deployments]

    endpoints = state.get("endpoints")
    if not isinstance(endpoints, Mapping):
        reasons.append("Service endpoint state was not recorded")
        endpoints = {}
    for namespace, service in expected_services:
        addresses = endpoints.get(f"{namespace}/{service}")
        if not addresses:
            reasons.append(f"Service {namespace}/{service} has no endpoints")
    evidence["services"] = {
        f"{namespace}/{service}": list(endpoints.get(f"{namespace}/{service}") or [])
        for namespace, service in expected_services
    }

    cilium = _daemonset(state, "kube-system", "cilium")
    if cilium is None:
        reasons.append("Cilium DaemonSet is not installed")
    elif not (int(cilium.get("desired") or 0) > 0 and int(cilium.get("ready") or 0) == int(cilium.get("desired") or 0)):
        reasons.append(
            f"Cilium DaemonSet is not fully ready ({cilium.get('ready')}/{cilium.get('desired')})"
        )
    calico = [
        item
        for item in state.get("daemonsets") or []
        if item.get("name") == "calico-node" or item.get("namespace") in ("calico-system", "tigera-operator")
    ]
    if calico:
        reasons.append("Calico resources are present; Calico is out of scope for this design")

    falco = _daemonset(state, "falco", "falco")
    tetragon = _daemonset(state, "kube-system", "tetragon")
    tracing_policies = list(state.get("tracing_policies") or [])
    evidence["daemonsets"] = {
        "falco": None if falco is None else dict(falco),
        "tetragon": None if tetragon is None else dict(tetragon),
        "tracing_policies": tracing_policies,
    }

    if case.runtime == "none":
        if falco is not None:
            reasons.append("Falco is installed in a non-runtime case")
        if tetragon is not None:
            reasons.append("Tetragon is installed in a non-runtime case")
        if tracing_policies:
            reasons.append(
                f"unexpected Tetragon TracingPolicies: {', '.join(tracing_policies)}"
            )
    elif case.runtime == "falco":
        if falco is None:
            reasons.append("Falco is not installed in a falco case")
        elif not (int(falco.get("desired") or 0) > 0 and int(falco.get("ready") or 0) == int(falco.get("desired") or 0)):
            reasons.append(
                f"Falco DaemonSet is not fully ready ({falco.get('ready')}/{falco.get('desired')})"
            )
        if tetragon is not None:
            reasons.append("Tetragon is installed in a falco case")
        if tracing_policies:
            reasons.append(
                f"unexpected Tetragon TracingPolicies in a falco case: {', '.join(tracing_policies)}"
            )
    elif case.runtime == "tetragon":
        if tetragon is None:
            reasons.append("Tetragon is not installed in a tetragon case")
        elif not (int(tetragon.get("desired") or 0) > 0 and int(tetragon.get("ready") or 0) == int(tetragon.get("desired") or 0)):
            reasons.append(
                f"Tetragon DaemonSet is not fully ready ({tetragon.get('ready')}/{tetragon.get('desired')})"
            )
        if falco is not None:
            reasons.append("Falco is installed in a tetragon case")
        if tracing_policies != [tetragon_policy]:
            reasons.append(
                f"Tetragon TracingPolicies are {tracing_policies}, expected exactly [{tetragon_policy!r}]"
            )

    runtime_health = state.get("runtime_tools") or {}
    if case.runtime != "none":
        health = runtime_health.get(case.runtime)
        if not isinstance(health, Mapping):
            reasons.append(f"health of runtime tool {case.runtime!r} was not recorded")
        else:
            if not health.get("healthy"):
                reasons.append(f"runtime tool {case.runtime!r} reports unhealthy pods")
            for error in health.get("errors") or []:
                reasons.append(f"runtime tool {case.runtime!r} error: {error}")
    else:
        for tool in ("falco", "tetragon"):
            health = runtime_health.get(tool)
            if isinstance(health, Mapping) and health.get("installed"):
                reasons.append(f"runtime tool {tool!r} is installed in a non-runtime case")

    cilium_release = _release(state, "cilium", "kube-system")
    if cilium_release is None:
        reasons.append("Helm release 'cilium' was not found in kube-system")
    elif str(cilium_release.get("status")) != "deployed":
        reasons.append(f"Helm release 'cilium' status is {cilium_release.get('status')!r}, expected 'deployed'")
    for tool, namespace in (("falco", "falco"), ("tetragon", "kube-system")):
        release = _release(state, tool, namespace)
        if case.runtime == tool:
            if release is None:
                reasons.append(f"Helm release {tool!r} was not found in {namespace}")
            elif str(release.get("status")) != "deployed":
                reasons.append(
                    f"Helm release {tool!r} status is {release.get('status')!r}, expected 'deployed'"
                )
        elif release is not None:
            reasons.append(f"Helm release {tool!r} is present in a {case.runtime!r} case")
    evidence["helm_releases"] = [
        {"name": item.get("name"), "namespace": item.get("namespace"), "status": item.get("status")}
        for item in state.get("helm_releases") or []
    ]

    return _gate("G6", reasons, evidence)
