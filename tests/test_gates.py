"""Tests for bench.gates: pure G1-G6 evaluation over recorded evidence."""

from __future__ import annotations

import copy
import json
import unittest
from typing import Any

from bench.detections import DEFAULT_SCOPE_BINARY, DEFAULT_TETRAGON_POLICY
from bench.gates import (
    G2_DNS_CLIENTS,
    G2_PROBES,
    evaluate_g1,
    evaluate_g2,
    evaluate_g3,
    evaluate_g4,
    evaluate_g5,
    evaluate_g6,
    placement_records,
)
from bench.matrix import load_design
from bench.settings import (
    EXPECTED_DEPLOYMENTS,
    EXPECTED_SERVICES,
    NETWORK_POLICY_SET,
    PLACEMENT_PLAN,
    TENANT_NAMESPACES,
    Thresholds,
)

NODES = ("cp-1", "worker-1", "worker-2")


def make_state(case: Any) -> dict[str, Any]:
    """A cluster state that matches the given case exactly."""
    nodes = [{"name": name, "ready": True, "roles": ["control-plane" if name == "cp-1" else "worker"]} for name in NODES]
    pods = []
    pod_ips: dict[tuple[str, str], str] = {}
    for index, placement in enumerate(PLACEMENT_PLAN, start=1):
        ip = f"10.244.{index // 5}.{index + 10}"
        pod_ips[(placement.namespace, placement.app)] = ip
        pods.append(
            {
                "namespace": placement.namespace,
                "name": f"{placement.app}-pod-{index}",
                "app": placement.app,
                "node": placement.node,
                "pod_ip": ip,
                "phase": "Running",
                "ready": True,
                "restart_count": 0,
                "image": "example/image:pinned",
                "container_id": f"containerd://{placement.app}-{index}",
                "start_time": "2026-12-20T00:00:00Z",
            }
        )
    endpoints = {
        f"{namespace}/{service}": [pod_ips[(namespace, service)]]
        for namespace, service in EXPECTED_SERVICES
    }
    deployments = [
        {"namespace": namespace, "name": name, "replicas": 1, "ready_replicas": 1, "available_replicas": 1}
        for namespace, name in EXPECTED_DEPLOYMENTS
    ]
    daemonsets = [{"namespace": "kube-system", "name": "cilium", "desired": 3, "ready": 3, "available": 3, "updated": 3}]
    releases = [
        {"name": "cilium", "namespace": "kube-system", "status": "deployed", "chart": "cilium-1.20.5", "revision": "1"}
    ]
    tracing_policies: list[str] = []
    policy_names = list(NETWORK_POLICY_SET) if case.network_policy == "on" else []
    network_policies = {namespace: list(policy_names) for namespace in TENANT_NAMESPACES}
    runtime_tools: dict[str, Any] = {
        "falco": {"installed": False, "healthy": False, "errors": []},
        "tetragon": {"installed": False, "healthy": False, "errors": []},
    }
    if case.runtime == "falco":
        daemonsets.append(
            {"namespace": "falco", "name": "falco", "desired": 3, "ready": 3, "available": 3, "updated": 3}
        )
        releases.append(
            {"name": "falco", "namespace": "falco", "status": "deployed", "chart": "falco-9.2.2", "revision": "1"}
        )
        runtime_tools["falco"] = {"installed": True, "healthy": True, "errors": []}
    elif case.runtime == "tetragon":
        daemonsets.append(
            {"namespace": "kube-system", "name": "tetragon", "desired": 3, "ready": 3, "available": 3, "updated": 3}
        )
        releases.append(
            {"name": "tetragon", "namespace": "kube-system", "status": "deployed", "chart": "tetragon-1.8.0", "revision": "1"}
        )
        tracing_policies = [DEFAULT_TETRAGON_POLICY]
        runtime_tools["tetragon"] = {"installed": True, "healthy": True, "errors": []}
    return {
        "captured_at_ns": 1_790_000_000_000_000_000,
        "nodes": nodes,
        "pods": pods,
        "deployments": deployments,
        "endpoints": endpoints,
        "daemonsets": daemonsets,
        "helm_releases": releases,
        "tracing_policies": tracing_policies,
        "network_policies": network_policies,
        "runtime_tools": runtime_tools,
    }


def make_g2_evidence(case: Any) -> dict[str, Any]:
    probes = []
    for spec in G2_PROBES:
        expected = "allowed"
        if spec.category == "cross-tenant" and case.network_policy == "on":
            expected = "blocked"
        probes.append({"id": spec.id, "observed": expected})
    dns = {client: {"resolved": True, "error": None} for client, _ in G2_DNS_CLIENTS}
    return {"probes": probes, "dns": dns}


def falco_line(nonce: str, ts_ns: int, rule: str = "Research Python Runtime Probe") -> str:
    return json.dumps(
        {
            "rule": rule,
            "priority": "Notice",
            "time": ts_ns,
            "output": f"Notice {rule} (proc.cmdline=/usr/local/bin/python -c pass {nonce})",
            "output_fields": {"proc.cmdline": f"/usr/local/bin/python -c pass {nonce}"},
        }
    )


def tetragon_line(nonce: str, ts_ns: int, binary: str = DEFAULT_SCOPE_BINARY) -> str:
    return json.dumps(
        {
            "process_exec": {
                "process": {
                    "binary": binary,
                    "arguments": f"-c pass {nonce}",
                    "start_time": ts_ns,
                },
                "time": ts_ns,
            }
        }
    )


def make_validity(case: Any, run_id: str, count: int = 20, *, missing: int = 0) -> dict[str, Any]:
    base = 1_790_000_000_000_000_000
    emitted = [
        {
            "run_id": run_id,
            "seq": seq,
            "nonce": f"valid-{run_id}-{seq}",
            "status": "emitted",
            "emit_before_ns": base + seq * 1_000_000_000,
        }
        for seq in range(count)
    ]
    events = []
    for seq in range(count - missing):
        nonce = f"valid-{run_id}-{seq}"
        ts_ns = base + seq * 1_000_000_000 + 500_000_000
        if case.runtime == "falco":
            events.append(falco_line(nonce, ts_ns))
        elif case.runtime == "tetragon":
            events.append(tetragon_line(nonce, ts_ns))
    return {
        "tool": case.runtime,
        "tool_healthy": True if case.runtime != "none" else None,
        "tool_errors": [],
        "emitted": emitted,
        "tool_events": events,
    }


def make_fortio(actual_qps: float, ok_requests: int = 7200, total_requests: int | None = None, p95_ms: float = 8.0) -> dict[str, Any]:
    """A parsed Fortio summary (bench.fortio.FortioSummary.to_dict()) for G5."""
    total = ok_requests if total_requests is None else total_requests
    return {
        "url": "http://web-w2.tenant-a.svc.cluster.local/",
        "labels": "window",
        "requested_qps": actual_qps,
        "actual_qps": actual_qps,
        "actual_duration_s": 120.0,
        "total_requests": total,
        "ok_requests": ok_requests,
        "error_pct": 0.0 if total == 0 else 100.0 * (total - ok_requests) / total,
        "connection_errors": 0,
        "p50_ms": 2.0,
        "p95_ms": p95_ms,
        "p99_ms": 12.0,
        "min_ms": 1.0,
        "max_ms": 50.0,
    }


def make_generator_records(count: int, rate: float = 10.0, run_id: str = "b001-r01-base", window_id: str = "inter") -> list[dict[str, Any]]:
    base = 1_790_000_000_000_000_000
    return [
        {
            "run_id": run_id,
            "case_id": "base",
            "window_id": window_id,
            "seq": seq,
            "nonce": f"evt-{run_id}-{window_id}-{seq}",
            "target_rate": rate,
            "scheduled_ns": base + int(seq / rate * 1e9),
            "emit_before_ns": base + int(seq / rate * 1e9),
            "emit_after_ns": base + int(seq / rate * 1e9) + 2_000_000,
            "status": "emitted",
        }
        for seq in range(count)
    ]


def make_headroom(
    *,
    fortio_cores: float = 0.3,
    fortio_limit: float = 1.0,
    throttled: int = 0,
    generator_cores: float = 0.1,
    generator_limit: float = 0.5,
) -> dict[str, Any]:
    return {
        "fortio_cpu_cores": fortio_cores,
        "fortio_cpu_limit_cores": fortio_limit,
        "fortio_throttled_periods": throttled,
        "generator_cpu_cores": generator_cores,
        "generator_cpu_limit_cores": generator_limit,
    }


def make_g5_args(**overrides: Any) -> dict[str, Any]:
    args: dict[str, Any] = {
        "window_id": "inter",
        "qps_target": 60.0,
        "event_rate_target": 10.0,
        "measurement_seconds": 120.0,
        "fortio": make_fortio(60.0, ok_requests=7200, total_requests=7200),
        "generator_records": make_generator_records(1200),
        "headroom": make_headroom(),
        "thresholds": Thresholds(),
        "min_events": None,
    }
    args.update(overrides)
    return args


class GateTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.design = load_design()
        cls.cases = {case.id: case for case in cls.design.cases}


# --------------------------------------------------------------------------
# G1
# --------------------------------------------------------------------------
class G1Tests(GateTestBase):
    def test_valid_state_passes(self) -> None:
        result = evaluate_g1(make_state(self.cases["base"]))
        self.assertTrue(result.applicable)
        self.assertTrue(result.passed, result.reasons)
        self.assertEqual(result.gate, "G1")
        self.assertEqual(len(result.evidence["placements"]), len(PLACEMENT_PLAN))

    def test_placement_records_include_required_fields(self) -> None:
        records = placement_records(make_state(self.cases["base"]))
        record = next(r for r in records if (r["namespace"], r["app"]) == ("tenant-a", "web-w2"))
        for field_name in ("pod", "node", "pod_ip", "image", "restart_count", "container_id", "start_time"):
            self.assertIsNotNone(record[field_name], field_name)
        self.assertEqual(record["node"], "worker-2")

    def test_node_missing_or_not_ready(self) -> None:
        state = make_state(self.cases["base"])
        state["nodes"] = [n for n in state["nodes"] if n["name"] != "worker-2"]
        result = evaluate_g1(state)
        self.assertFalse(result.passed)
        self.assertTrue(any("worker-2 is missing" in reason for reason in result.reasons))

        state = make_state(self.cases["base"])
        state["nodes"][1]["ready"] = False
        result = evaluate_g1(state)
        self.assertFalse(result.passed)
        self.assertTrue(any("worker-1 is not Ready" in reason for reason in result.reasons))

    def test_wrong_node_fails(self) -> None:
        state = make_state(self.cases["base"])
        pod = next(p for p in state["pods"] if p["app"] == "web-w2")
        pod["node"] = "worker-1"
        result = evaluate_g1(state)
        self.assertFalse(result.passed)
        self.assertTrue(any("tenant-a/web-w2" in reason and "planned 'worker-2'" in reason for reason in result.reasons))

    def test_missing_pod_and_duplicate_pod_fail(self) -> None:
        state = make_state(self.cases["base"])
        state["pods"] = [p for p in state["pods"] if not (p["namespace"] == "tenant-b" and p["app"] == "web")]
        result = evaluate_g1(state)
        self.assertFalse(result.passed)
        self.assertTrue(any("tenant-b/web is missing" in reason for reason in result.reasons))

        state = make_state(self.cases["base"])
        duplicate = copy.deepcopy(next(p for p in state["pods"] if p["app"] == "web-w1"))
        duplicate["name"] = "web-w1-pod-extra"
        duplicate["pod_ip"] = "10.244.9.99"
        state["pods"].append(duplicate)
        result = evaluate_g1(state)
        self.assertFalse(result.passed)
        self.assertTrue(any("expected exactly one pod for tenant-a/web-w1" in reason for reason in result.reasons))

    def test_pod_must_be_running_ready_and_have_ip(self) -> None:
        for field_name, value, needle in (
            ("phase", "Pending", "phase"),
            ("ready", False, "not Ready"),
            ("pod_ip", None, "no recorded pod IP"),
        ):
            with self.subTest(field=field_name):
                state = make_state(self.cases["base"])
                pod = next(p for p in state["pods"] if p["app"] == "probe-generator")
                pod[field_name] = value
                result = evaluate_g1(state)
                self.assertFalse(result.passed)
                self.assertTrue(any("tenant-a/probe-generator" in r and needle in r for r in result.reasons))

    def test_service_endpoints_must_contain_pod_ip(self) -> None:
        state = make_state(self.cases["np"])
        state["endpoints"]["tenant-a/web-w2"] = ["10.244.99.99"]
        result = evaluate_g1(state)
        self.assertFalse(result.passed)
        self.assertTrue(any("Service tenant-a/web-w2 endpoints" in reason for reason in result.reasons))

        state = make_state(self.cases["np"])
        state["endpoints"]["tenant-a/web-w2"] = []
        result = evaluate_g1(state)
        self.assertFalse(result.passed)
        self.assertTrue(any("Service tenant-a/web-w2 has no endpoints" in reason for reason in result.reasons))

    def test_baseline_drift_fails_post_check(self) -> None:
        pre = make_state(self.cases["base"])
        baseline = placement_records(pre)

        post = make_state(self.cases["base"])
        next(p for p in post["pods"] if p["app"] == "web-w2")["pod_ip"] = "10.244.7.77"
        result = evaluate_g1(post, baseline=baseline)
        self.assertFalse(result.passed)
        self.assertTrue(any("pod IP changed during the run" in reason for reason in result.reasons))

        post = make_state(self.cases["base"])
        next(p for p in post["pods"] if p["app"] == "web-w1")["restart_count"] = 1
        result = evaluate_g1(post, baseline=baseline)
        self.assertFalse(result.passed)
        self.assertTrue(any("restart count changed during the run" in reason for reason in result.reasons))

        post = make_state(self.cases["base"])
        next(p for p in post["pods"] if p["app"] == "web-w1")["container_id"] = "containerd://restarted"
        result = evaluate_g1(post, baseline=baseline)
        self.assertFalse(result.passed)
        self.assertTrue(any("container ID changed during the run" in reason for reason in result.reasons))

    def test_unchanged_post_state_passes_with_baseline(self) -> None:
        baseline = placement_records(make_state(self.cases["tetragon"]))
        result = evaluate_g1(make_state(self.cases["tetragon"]), baseline=baseline)
        self.assertTrue(result.passed, result.reasons)
        self.assertTrue(result.evidence["baseline_checked"])


# --------------------------------------------------------------------------
# G2
# --------------------------------------------------------------------------
class G2Tests(GateTestBase):
    def test_all_cases_pass_with_expected_pattern(self) -> None:
        for case in self.design.cases:
            with self.subTest(case=case.id):
                result = evaluate_g2(case, make_g2_evidence(case))
                self.assertTrue(result.passed, result.reasons)
                self.assertEqual(len(result.evidence["probes"]), len(G2_PROBES))
                self.assertEqual(len(result.evidence["dns"]), len(G2_DNS_CLIENTS))

    def test_cross_tenant_allowed_when_policy_on_fails(self) -> None:
        case = self.cases["np"]
        evidence = make_g2_evidence(case)
        cross = next(p for p in evidence["probes"] if p["id"] == "cross-tenant-b-to-web-w2")
        cross["observed"] = "allowed"
        result = evaluate_g2(case, evidence)
        self.assertFalse(result.passed)
        self.assertTrue(any("cross-tenant-b-to-web-w2" in reason and "expected blocked" in reason for reason in result.reasons))

    def test_cross_tenant_blocked_when_policy_off_fails(self) -> None:
        case = self.cases["base"]
        evidence = make_g2_evidence(case)
        cross = next(p for p in evidence["probes"] if p["id"] == "cross-tenant-c-to-web-w2")
        cross["observed"] = "timeout"
        result = evaluate_g2(case, evidence)
        self.assertFalse(result.passed)
        self.assertTrue(any("cross-tenant-c-to-web-w2" in reason and "expected allowed" in reason for reason in result.reasons))

    def test_blocked_outcomes_accepted_when_policy_on(self) -> None:
        case = self.cases["np-falco"]
        for outcome in ("blocked", "connection_refused", "timeout"):
            with self.subTest(outcome=outcome):
                evidence = make_g2_evidence(case)
                for probe in evidence["probes"]:
                    if probe["id"].startswith("cross-tenant"):
                        probe["observed"] = outcome
                result = evaluate_g2(case, evidence)
                self.assertTrue(result.passed, result.reasons)

    def test_in_tenant_blocked_fails_for_every_case(self) -> None:
        case = self.cases["np"]
        evidence = make_g2_evidence(case)
        probe = next(p for p in evidence["probes"] if p["id"] == "in-tenant-fortio-web-w1")
        probe["observed"] = "blocked"
        result = evaluate_g2(case, evidence)
        self.assertFalse(result.passed)
        self.assertTrue(any("in-tenant-fortio-web-w1" in reason for reason in result.reasons))

    def test_missing_probe_fails(self) -> None:
        case = self.cases["base"]
        evidence = make_g2_evidence(case)
        evidence["probes"] = [p for p in evidence["probes"] if p["id"] != "in-tenant-tenant-c-web"]
        result = evaluate_g2(case, evidence)
        self.assertFalse(result.passed)
        self.assertTrue(any("in-tenant-tenant-c-web is missing" in reason for reason in result.reasons))

    def test_dns_failures_and_missing_clients_fail(self) -> None:
        case = self.cases["base"]
        evidence = make_g2_evidence(case)
        evidence["dns"]["tenant-a/fortio-client"]["resolved"] = False
        evidence["dns"]["tenant-a/fortio-client"]["error"] = "NXDOMAIN"
        result = evaluate_g2(case, evidence)
        self.assertFalse(result.passed)
        self.assertTrue(any("DNS resolution failed from tenant-a/fortio-client: NXDOMAIN" in r for r in result.reasons))

        evidence = make_g2_evidence(case)
        del evidence["dns"]["tenant-b/test-client"]
        result = evaluate_g2(case, evidence)
        self.assertFalse(result.passed)
        self.assertTrue(any("DNS probe for tenant-b/test-client is missing" in reason for reason in result.reasons))


# --------------------------------------------------------------------------
# G3
# --------------------------------------------------------------------------
class G3Tests(GateTestBase):
    def test_non_runtime_case_not_applicable(self) -> None:
        case = self.cases["base"]
        result = evaluate_g3(case, {}, run_id="b001-r01-base", thresholds=Thresholds())
        self.assertFalse(result.applicable)
        self.assertIsNone(result.passed)
        self.assertEqual(result.reasons, ())

    def test_falco_and_tetragon_pass(self) -> None:
        for index, (case_id, runtime) in enumerate((("falco", "falco"), ("np-tetragon", "tetragon")), start=2):
            with self.subTest(case=case_id):
                case = self.cases[case_id]
                run_id = f"b001-r{index:02d}-{case_id}"
                validity = make_validity(case, run_id)
                result = evaluate_g3(case, validity, run_id=run_id, thresholds=Thresholds())
                self.assertTrue(result.applicable)
                self.assertTrue(result.passed, result.reasons)
                self.assertEqual(result.evidence["tool"], runtime)
                self.assertEqual(result.evidence["emitted"], 20)
                self.assertEqual(result.evidence["matched_unique"], 20)
                self.assertEqual(result.evidence["attributed_fraction"], 1.0)
                self.assertEqual(result.evidence["duplicate_matches"], 0)

    def test_missing_validity_probe_fails(self) -> None:
        case = self.cases["np-falco"]
        run_id = "b001-r03-np-falco"
        validity = make_validity(case, run_id, missing=1)
        result = evaluate_g3(case, validity, run_id=run_id, thresholds=Thresholds())
        self.assertFalse(result.passed)
        self.assertTrue(any("19/20" in reason for reason in result.reasons))
        self.assertEqual(result.evidence["matched_unique"], 19)

    def test_duplicate_tool_record_fails(self) -> None:
        case = self.cases["falco"]
        run_id = "b001-r03-falco"
        validity = make_validity(case, run_id)
        validity["tool_events"].append(validity["tool_events"][0])
        result = evaluate_g3(case, validity, run_id=run_id, thresholds=Thresholds())
        self.assertFalse(result.passed)
        self.assertTrue(any("duplicate tool record" in reason for reason in result.reasons))
        self.assertEqual(result.evidence["duplicate_matches"], 1)

    def test_out_of_scope_records_do_not_match(self) -> None:
        case = self.cases["falco"]
        run_id = "b001-r03-falco"
        validity = make_validity(case, run_id, missing=1)
        # The missing nonce appears under a different Falco rule (out of scope).
        validity["tool_events"].append(
            falco_line(f"valid-{run_id}-19", 1_790_000_020_000_000_000, rule="Some Other Rule")
        )
        result = evaluate_g3(case, validity, run_id=run_id, thresholds=Thresholds())
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["matched_unique"], 19)
        self.assertEqual(result.evidence["out_of_scope_records"], 1)

        # Same for Tetragon: a different binary is out of scope.
        case = self.cases["tetragon"]
        run_id = "b001-r04-tetragon"
        validity = make_validity(case, run_id, missing=1)
        validity["tool_events"].append(
            tetragon_line(f"valid-{run_id}-19", 1_790_000_020_000_000_000, binary="/bin/sh")
        )
        result = evaluate_g3(case, validity, run_id=run_id, thresholds=Thresholds())
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["matched_unique"], 19)

    def test_wrong_nonce_prefix_fails(self) -> None:
        case = self.cases["falco"]
        run_id = "b001-r03-falco"
        validity = make_validity(case, run_id)
        validity["emitted"][0]["nonce"] = "valid-someone-else-0"
        result = evaluate_g3(case, validity, run_id=run_id, thresholds=Thresholds())
        self.assertFalse(result.passed)
        self.assertTrue(any("does not follow valid-<run_id>-<seq>" in reason for reason in result.reasons))

    def test_no_emitted_probes_fails(self) -> None:
        case = self.cases["tetragon"]
        run_id = "b001-r04-tetragon"
        validity = make_validity(case, run_id)
        validity["emitted"] = []
        result = evaluate_g3(case, validity, run_id=run_id, thresholds=Thresholds())
        self.assertFalse(result.passed)
        self.assertTrue(any("no validity probes were emitted" in reason for reason in result.reasons))

    def test_tool_health_and_mismatch_fail(self) -> None:
        case = self.cases["falco"]
        run_id = "b001-r03-falco"
        validity = make_validity(case, run_id)
        validity["tool_healthy"] = False
        validity["tool_errors"] = ["falco pod falco-abc restarted"]
        validity["tool"] = "tetragon"
        result = evaluate_g3(case, validity, run_id=run_id, thresholds=Thresholds())
        self.assertFalse(result.passed)
        joined = "\n".join(result.reasons)
        self.assertIn("case runtime is 'falco'", joined)
        self.assertIn("runtime tool pods are not healthy", joined)
        self.assertIn("runtime tool error: falco pod falco-abc restarted", joined)

        validity = make_validity(case, run_id)
        validity["tool_healthy"] = None
        result = evaluate_g3(case, validity, run_id=run_id, thresholds=Thresholds())
        self.assertFalse(result.passed)
        self.assertIn("runtime tool health was not recorded", "\n".join(result.reasons))

    def test_parse_errors_and_banners_are_tolerated(self) -> None:
        case = self.cases["falco"]
        run_id = "b001-r03-falco"
        validity = make_validity(case, run_id)
        validity["tool_events"] = [
            "Falco banner: starting...",
            "{not json",
            {"rule": "Incomplete"},
        ] + validity["tool_events"]
        result = evaluate_g3(case, validity, run_id=run_id, thresholds=Thresholds())
        self.assertTrue(result.passed, result.reasons)
        self.assertEqual(result.evidence["matched_unique"], 20)


# --------------------------------------------------------------------------
# G4
# --------------------------------------------------------------------------
def make_chrony(start: dict[str, float] | None = None, end: dict[str, float] | None = None) -> dict[str, Any]:
    return {
        "start": {"cp-1": 0.1, "worker-1": 0.2, "worker-2": -0.3} if start is None else start,
        "end": {"cp-1": 0.0, "worker-1": -0.1, "worker-2": 0.4} if end is None else end,
    }


class G4Tests(unittest.TestCase):
    def test_within_threshold_passes_including_boundary(self) -> None:
        result = evaluate_g4(make_chrony(start={"cp-1": 5.0, "worker-1": -5.0, "worker-2": 0.0}), threshold_ms=5.0)
        self.assertTrue(result.passed, result.reasons)
        self.assertEqual(result.evidence["threshold_ms"], 5.0)

    def test_offset_above_threshold_fails_at_start_or_end(self) -> None:
        result = evaluate_g4(make_chrony(start={"cp-1": 5.01, "worker-1": 0.0, "worker-2": 0.0}), threshold_ms=5.0)
        self.assertFalse(result.passed)
        self.assertTrue(any("cp-1 chrony offset at start" in reason for reason in result.reasons))

        result = evaluate_g4(make_chrony(end={"cp-1": 0.0, "worker-1": -6.0, "worker-2": 0.0}), threshold_ms=5.0)
        self.assertFalse(result.passed)
        self.assertTrue(any("worker-1 chrony offset at end" in reason for reason in result.reasons))

    def test_missing_phase_node_or_bad_values_fail(self) -> None:
        result = evaluate_g4({"start": {"cp-1": 0.0}}, threshold_ms=5.0)
        joined = "\n".join(result.reasons)
        self.assertFalse(result.passed)
        self.assertIn("missing at end", joined)
        self.assertIn("worker-1 is missing at start", joined)
        self.assertIn("worker-2 is missing at start", joined)

        result = evaluate_g4(
            make_chrony(start={"cp-1": "abc", "worker-1": 0.0, "worker-2": float("nan")}),
            threshold_ms=5.0,
        )
        joined = "\n".join(result.reasons)
        self.assertFalse(result.passed)
        self.assertIn("cp-1 at start is not numeric", joined)
        self.assertIn("worker-2 at start is not finite", joined)

        result = evaluate_g4({}, threshold_ms=5.0)
        self.assertFalse(result.passed)
        self.assertIn("chrony offsets are missing at start of the window", "\n".join(result.reasons))


# --------------------------------------------------------------------------
# G5
# --------------------------------------------------------------------------
class G5Tests(unittest.TestCase):
    def test_valid_window_passes(self) -> None:
        result = evaluate_g5(**make_g5_args())
        self.assertTrue(result.passed, result.reasons)
        self.assertAlmostEqual(result.evidence["qps_achieved"], 60.0)
        self.assertEqual(result.evidence["events_emitted"], 1200)
        self.assertAlmostEqual(result.evidence["event_rate_achieved"], 10.0)
        self.assertAlmostEqual(result.evidence["fortio_cpu_limit_pct"], 30.0)
        self.assertAlmostEqual(result.evidence["generator_cpu_limit_pct"], 20.0)

    def test_qps_deviation_beyond_tolerance_fails_and_boundary_passes(self) -> None:
        result = evaluate_g5(**make_g5_args(fortio=make_fortio(63.0)))
        self.assertTrue(result.passed, result.reasons)  # exactly +5%
        result = evaluate_g5(**make_g5_args(fortio=make_fortio(57.0)))
        self.assertTrue(result.passed, result.reasons)  # exactly -5%
        result = evaluate_g5(**make_g5_args(fortio=make_fortio(63.1)))
        self.assertFalse(result.passed)
        self.assertTrue(any("achieved HTTP QPS 63.100 deviates" in reason for reason in result.reasons))
        result = evaluate_g5(**make_g5_args(fortio=make_fortio(56.9)))
        self.assertFalse(result.passed)

    def test_event_rate_deviation_fails_and_boundary_passes(self) -> None:
        # 1260 events / 120 s = 10.5/s (+5%); 1259 -> 10.4917/s (-4.9%? no, +4.9%)
        result = evaluate_g5(**make_g5_args(generator_records=make_generator_records(1260)))
        self.assertTrue(result.passed, result.reasons)
        result = evaluate_g5(**make_g5_args(generator_records=make_generator_records(1140)))
        self.assertTrue(result.passed, result.reasons)  # exactly -5%
        result = evaluate_g5(**make_g5_args(generator_records=make_generator_records(1300)))
        self.assertFalse(result.passed)
        self.assertTrue(any("achieved event rate" in reason for reason in result.reasons))
        result = evaluate_g5(**make_g5_args(generator_records=make_generator_records(1100)))
        self.assertFalse(result.passed)

    def test_skipped_and_warmup_like_records_do_not_count(self) -> None:
        records = make_generator_records(600)
        skipped = [dict(r, seq=1000 + i, nonce=f"evt-warm-b001-r01-base-inter-warm-{i}", status="skipped") for i, r in enumerate(records)]
        other_window = make_generator_records(1200, window_id="intra")
        result = evaluate_g5(**make_g5_args(generator_records=records + skipped))
        # 600/120 = 5/s, far below 10/s -> fails; skipped records not counted.
        self.assertFalse(result.passed)
        self.assertEqual(result.evidence["events_emitted"], 600)
        # Records from another window are also counted only if evt- prefixed... the
        # evaluator trusts the window slice handed by the runner; verify the count.
        result = evaluate_g5(**make_g5_args(generator_records=records + other_window))
        self.assertEqual(result.evidence["events_emitted"], 1800)

    def test_min_events_enforced_for_sweep(self) -> None:
        # 1900 events in 200 s = 9.5/s (within 5% of 10/s) but < 2000 min events.
        result = evaluate_g5(
            **make_g5_args(
                measurement_seconds=200.0,
                generator_records=make_generator_records(1900, rate=10.0),
                min_events=2000,
            )
        )
        self.assertFalse(result.passed)
        self.assertTrue(any("at least 2000 are required" in reason for reason in result.reasons))
        result = evaluate_g5(
            **make_g5_args(
                measurement_seconds=200.0,
                generator_records=make_generator_records(2000, rate=10.0),
                min_events=2000,
            )
        )
        self.assertTrue(result.passed, result.reasons)

    def test_missing_fortio_or_zero_ok_requests_fails(self) -> None:
        result = evaluate_g5(**make_g5_args(fortio=None))
        self.assertFalse(result.passed)
        self.assertIn("no Fortio result was recorded", "\n".join(result.reasons))
        result = evaluate_g5(**make_g5_args(fortio=make_fortio(60.0, ok_requests=0, total_requests=7200)))
        self.assertFalse(result.passed)
        self.assertIn("zero successful HTTP requests", "\n".join(result.reasons))

    def test_non_positive_targets_fail(self) -> None:
        result = evaluate_g5(**make_g5_args(qps_target=0.0, event_rate_target=-1.0, measurement_seconds=0.0))
        self.assertFalse(result.passed)
        joined = "\n".join(result.reasons)
        self.assertIn("QPS target", joined)
        self.assertIn("event-rate target", joined)
        self.assertIn("measurement duration", joined)

    def test_headroom_violations_fail(self) -> None:
        result = evaluate_g5(**make_g5_args(headroom=None))
        self.assertFalse(result.passed)
        self.assertIn("client headroom metrics were not recorded", "\n".join(result.reasons))

        result = evaluate_g5(**make_g5_args(headroom=make_headroom(fortio_cores=0.61, fortio_limit=1.0)))
        self.assertFalse(result.passed)
        self.assertTrue(any("Fortio client used 61.0% of its CPU limit" in reason for reason in result.reasons))

        result = evaluate_g5(**make_g5_args(headroom=make_headroom(fortio_cores=0.60, fortio_limit=1.0)))
        self.assertTrue(result.passed, result.reasons)  # exactly 60% is allowed (< 60%? boundary passes at limit)

        result = evaluate_g5(**make_g5_args(headroom=make_headroom(throttled=1)))
        self.assertFalse(result.passed)
        self.assertTrue(any("was throttled in 1 period" in reason for reason in result.reasons))

        result = evaluate_g5(**make_g5_args(headroom=make_headroom(generator_cores=0.13, generator_limit=0.5)))
        self.assertFalse(result.passed)
        self.assertTrue(any("probe generator used 26.0% of its CPU limit" in reason for reason in result.reasons))

        incomplete = make_headroom()
        del incomplete["generator_cpu_limit_cores"]
        result = evaluate_g5(**make_g5_args(headroom=incomplete))
        self.assertFalse(result.passed)
        self.assertIn("generator CPU headroom evidence is incomplete", "\n".join(result.reasons))

        result = evaluate_g5(**make_g5_args(headroom=make_headroom(fortio_cores=0.3, fortio_limit=0.0)))
        self.assertFalse(result.passed)


# --------------------------------------------------------------------------
# G6
# --------------------------------------------------------------------------
class G6Tests(GateTestBase):
    def test_all_cases_pass_with_matching_state(self) -> None:
        for case in self.design.cases:
            with self.subTest(case=case.id):
                result = evaluate_g6(case, make_state(case))
                self.assertTrue(result.passed, result.reasons)
                self.assertEqual(result.evidence["case_id"], case.id)

    def test_network_policy_mismatch_fails(self) -> None:
        case = self.cases["base"]  # network_policy off
        state = make_state(case)
        state["network_policies"]["tenant-a"].append("default-deny-all")
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertTrue(any("unexpected NetworkPolicies in tenant-a" in reason for reason in result.reasons))

        case = self.cases["np-tetragon"]  # network_policy on
        state = make_state(case)
        state["network_policies"]["tenant-b"] = ["default-deny-all"]
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        joined = "\n".join(result.reasons)
        self.assertIn("NetworkPolicies missing in tenant-b: allow-dns-egress, allow-same-tenant", joined)

        state = make_state(case)
        state["network_policies"] = None
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("NetworkPolicy state was not recorded", "\n".join(result.reasons))

    def test_missing_deployment_or_endpoint_fails(self) -> None:
        case = self.cases["falco"]
        state = make_state(case)
        state["deployments"] = [d for d in state["deployments"] if d["name"] != "probe-generator"]
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("tenant-a/probe-generator", "\n".join(result.reasons))

        state = make_state(case)
        state["endpoints"]["tenant-c/web"] = []
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("Service tenant-c/web has no endpoints", "\n".join(result.reasons))

        state = make_state(case)
        del state["endpoints"]
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("Service endpoint state was not recorded", "\n".join(result.reasons))

    def test_cilium_and_calico_checks(self) -> None:
        case = self.cases["base"]
        state = make_state(case)
        state["daemonsets"] = [d for d in state["daemonsets"] if d["name"] != "cilium"]
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("Cilium DaemonSet is not installed", "\n".join(result.reasons))

        state = make_state(case)
        state["daemonsets"][0]["ready"] = 2
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertTrue(any("Cilium DaemonSet is not fully ready (2/3)" in reason for reason in result.reasons))

        state = make_state(case)
        state["daemonsets"].append({"namespace": "calico-system", "name": "calico-node", "desired": 3, "ready": 3})
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("Calico resources are present", "\n".join(result.reasons))

    def test_runtime_tool_exclusivity(self) -> None:
        # falco case with tetragon also present
        case = self.cases["falco"]
        state = make_state(case)
        state["daemonsets"].append({"namespace": "kube-system", "name": "tetragon", "desired": 3, "ready": 3})
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("Tetragon is installed in a falco case", "\n".join(result.reasons))

        # non-runtime case with falco present
        case = self.cases["np"]
        state = make_state(case)
        state["daemonsets"].append({"namespace": "falco", "name": "falco", "desired": 3, "ready": 3})
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("Falco is installed in a non-runtime case", "\n".join(result.reasons))

        # non-runtime case with a stray tracing policy
        state = make_state(case)
        state["tracing_policies"] = [DEFAULT_TETRAGON_POLICY]
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertTrue(any("unexpected Tetragon TracingPolicies" in reason for reason in result.reasons))

        # tetragon case without its tracing policy / with a wrong one
        case = self.cases["np-tetragon"]
        state = make_state(case)
        state["tracing_policies"] = []
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("TracingPolicies are []", "\n".join(result.reasons))

        state = make_state(case)
        state["tracing_policies"] = [DEFAULT_TETRAGON_POLICY, "extra-policy"]
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)

        # tetragon case with falco present
        state = make_state(case)
        state["daemonsets"].append({"namespace": "falco", "name": "falco", "desired": 3, "ready": 3})
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("Falco is installed in a tetragon case", "\n".join(result.reasons))

    def test_runtime_daemonset_readiness(self) -> None:
        case = self.cases["tetragon"]
        state = make_state(case)
        tetragon = next(d for d in state["daemonsets"] if d["name"] == "tetragon")
        tetragon["ready"] = 1
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertTrue(any("Tetragon DaemonSet is not fully ready (1/3)" in reason for reason in result.reasons))

        case = self.cases["falco"]
        state = make_state(case)
        falco = next(d for d in state["daemonsets"] if d["name"] == "falco")
        falco["ready"] = 2
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertTrue(any("Falco DaemonSet is not fully ready (2/3)" in reason for reason in result.reasons))

    def test_helm_release_checks(self) -> None:
        case = self.cases["base"]
        state = make_state(case)
        state["helm_releases"] = []
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("Helm release 'cilium' was not found", "\n".join(result.reasons))

        state = make_state(case)
        state["helm_releases"][0]["status"] = "failed"
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("status is 'failed'", "\n".join(result.reasons))

        case = self.cases["tetragon"]
        state = make_state(case)
        state["helm_releases"] = [r for r in state["helm_releases"] if r["name"] != "tetragon"]
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("Helm release 'tetragon' was not found", "\n".join(result.reasons))

        state = make_state(case)
        state["helm_releases"].append({"name": "falco", "namespace": "falco", "status": "deployed"})
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        joined = "\n".join(result.reasons)
        self.assertIn("Helm release 'falco' is present in a 'tetragon' case", joined)

        state = make_state(self.cases["falco"])
        state["helm_releases"].append({"name": "tetragon", "namespace": "kube-system", "status": "deployed"})
        result = evaluate_g6(self.cases["falco"], state)
        self.assertFalse(result.passed)
        self.assertIn("Helm release 'tetragon' is present in a 'falco' case", "\n".join(result.reasons))

    def test_runtime_tool_health_checks(self) -> None:
        case = self.cases["falco"]
        state = make_state(case)
        state["runtime_tools"]["falco"] = {"installed": True, "healthy": False, "errors": ["falco pod crashloop"]}
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        joined = "\n".join(result.reasons)
        self.assertIn("runtime tool 'falco' reports unhealthy pods", joined)
        self.assertIn("runtime tool 'falco' error: falco pod crashloop", joined)

        state = make_state(case)
        del state["runtime_tools"]["falco"]
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("health of runtime tool 'falco' was not recorded", "\n".join(result.reasons))

        # Non-runtime case with an installed runtime tool recorded via runtime_tools.
        case = self.cases["np"]
        state = make_state(case)
        state["runtime_tools"]["falco"] = {"installed": True, "healthy": True, "errors": []}
        result = evaluate_g6(case, state)
        self.assertFalse(result.passed)
        self.assertIn("runtime tool 'falco' is installed in a non-runtime case", "\n".join(result.reasons))


if __name__ == "__main__":
    unittest.main()
