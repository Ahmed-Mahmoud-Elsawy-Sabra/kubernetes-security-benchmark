"""Tests for bench.runner: state machine, gates wiring, retries, resumability.

A FakeBackend implements every cluster side effect in memory; all side-effect
ordering, evidence shapes, and error paths are exercised without a cluster.
"""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from collections import defaultdict
from dataclasses import replace
from pathlib import Path
from typing import Any, Mapping

from bench.design import plan_main_block
from bench.detections import DEFAULT_SCOPE_BINARY, DEFAULT_TETRAGON_POLICY
from bench.gates import G2_DNS_CLIENTS, G2_PROBES
from bench.layout import write_json
from bench.matrix import load_design
from bench.runner import (
    RUN_FAILED,
    RUN_INVALID,
    RUN_VALID,
    Backend,
    BackendError,
    Runner,
    RunnerError,
    WindowSpec,
)
from bench.settings import (
    EXPECTED_DEPLOYMENTS,
    EXPECTED_SERVICES,
    NETWORK_POLICY_SET,
    PLACEMENT_PLAN,
    RETRY_BACKOFF_SECONDS,
    TENANT_NAMESPACES,
    WindowSettings,
    build_settings,
)

NODES = ("cp-1", "worker-1", "worker-2")
PILOT_LOADS = {"QPS_inter": 60, "QPS_intra": 40, "C_inter": 8, "C_intra": 4}
BASE_NS = 1_790_000_000_000_000_000
HOUR_NS = 3_600_000_000_000


# --------------------------------------------------------------------------
# evidence builders
# --------------------------------------------------------------------------
def make_cluster_state(case: Any) -> dict[str, Any]:
    nodes = [
        {"name": name, "ready": True, "roles": ["control-plane" if name == "cp-1" else "worker"]}
        for name in NODES
    ]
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
    daemonsets = [
        {"namespace": "kube-system", "name": "cilium", "desired": 3, "ready": 3, "available": 3, "updated": 3}
    ]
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
        "captured_at_ns": BASE_NS,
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


def make_g2_evidence(case: Any, *, fail: bool = False) -> dict[str, Any]:
    probes = []
    for index, spec in enumerate(G2_PROBES):
        expected = "allowed"
        if spec.category == "cross-tenant" and case.network_policy == "on":
            expected = "blocked"
        observed = expected
        if fail and index == len(G2_PROBES) - 1:
            observed = "blocked" if expected == "allowed" else "allowed"
        probes.append({"id": spec.id, "observed": observed})
    dns = {client: {"resolved": True, "error": None} for client, _ in G2_DNS_CLIENTS}
    return {"probes": probes, "dns": dns}


def falco_line(nonce: str, ts_ns: int) -> str:
    return json.dumps(
        {
            "rule": "Research Python Runtime Probe",
            "priority": "Notice",
            "time": ts_ns,
            "output": f"Notice Research Python Runtime Probe (proc.cmdline=/usr/local/bin/python -c pass {nonce})",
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


def tool_line(runtime: str, nonce: str, ts_ns: int) -> str:
    return falco_line(nonce, ts_ns) if runtime == "falco" else tetragon_line(nonce, ts_ns)


def make_validity(case: Any, run_id: str, count: int, *, missing: int = 0) -> dict[str, Any]:
    # The real generator numbers validity probes from 1 (range(1, count + 1)).
    emitted = [
        {
            "run_id": run_id,
            "seq": seq,
            "nonce": f"valid-{run_id}-{seq}",
            "status": "emitted",
            "emit_before_ns": BASE_NS + seq * 1_000_000_000,
        }
        for seq in range(1, count + 1)
    ]
    events = [
        tool_line(case.runtime, f"valid-{run_id}-{seq}", BASE_NS + seq * 1_000_000_000 + 500_000_000)
        for seq in range(1, count - missing + 1)
    ]
    return {
        "tool": case.runtime,
        "tool_healthy": True,
        "tool_errors": [],
        "emitted": emitted,
        "tool_events": events,
    }


def make_fortio_document(spec: WindowSpec, *, qps: float, duration_s: float) -> dict[str, Any]:
    total = max(1, int(round(qps * duration_s)))
    return {
        "URL": spec.target_url,
        "Labels": f"{spec.run_id}-{spec.window_id}",
        "RequestedQPS": str(spec.qps_target),
        "ActualQPS": qps,
        "ActualDuration": duration_s,
        "DurationHistogram": {
            "Count": total,
            "Min": 0.001,
            "Max": 0.05,
            "Percentiles": [
                {"Percentage": 50, "Value": 0.002},
                {"Percentage": 95, "Value": 0.008},
                {"Percentage": 99, "Value": 0.012},
            ],
            "Data": [],
        },
        "StatusCodes": {"200": total},
        "ConnectionErrors": 0,
    }


def make_window_evidence(
    spec: WindowSpec,
    *,
    start_ns: int,
    qps: float,
    bad_chrony: bool = False,
) -> dict[str, Any]:
    duration = spec.measurement_seconds
    ended_ns = start_ns + int(duration * 1_000_000_000)
    rate = spec.event_rate_target
    count = int(round(rate * duration))
    records: list[dict[str, Any]] = []
    for seq in range(count):
        scheduled = start_ns + int(seq * 1_000_000_000 / rate)
        records.append(
            {
                "run_id": spec.run_id,
                "block_id": spec.block_id,
                "case_id": spec.case_id,
                "window_id": spec.window_id,
                "topology": spec.topology,
                "seq": seq,
                "nonce": f"evt-{spec.run_id}-{spec.window_id}-{seq}",
                "target_rate": rate,
                "scheduled_ns": scheduled,
                "emit_before_ns": scheduled,
                "emit_after_ns": scheduled + 2_000_000,
                "node": "worker-1",
                "pod_ip": "10.244.1.50",
                "status": "emitted",
            }
        )
    case = None  # runtime is inferred from the spec only in the backend; see FakeBackend
    del case
    offset = 10.0 if bad_chrony else 0.2
    chrony = {
        "start": {"cp-1": offset, "worker-1": -0.1, "worker-2": 0.3},
        "end": {"cp-1": -offset, "worker-1": 0.2, "worker-2": -0.2},
    }
    return {
        "started_at_ns": start_ns,
        "ended_at_ns": ended_ns,
        "warmup": {"ok": True, "duration_s": spec.warmup_seconds},
        "fortio_document": make_fortio_document(spec, qps=qps, duration_s=duration),
        "fortio_error": None,
        "fortio_pod": {
            "name": f"fortio-{spec.window_id}",
            "node": "worker-1",
            "cpu_limit_cores": 1.0,
        },
        "generator_records": records,
        "tool_events": [],
        "chrony": chrony,
        "headroom": {
            "fortio_cpu_cores": 0.3,
            "fortio_cpu_limit_cores": 1.0,
            "fortio_throttled_periods": 0,
            "generator_cpu_cores": 0.1,
            "generator_cpu_limit_cores": 0.5,
        },
        "metrics": {
            "agent_cpu_cores_falco": 0.05,
            "agent_memory_mib_falco": 200.0,
            "agent_cpu_cores_tetragon": 0.06,
            "agent_memory_mib_tetragon": 220.0,
            "agent_cpu_cores_cilium": 0.08,
            "agent_memory_mib_cilium": 150.0,
            "node_cpu_pct_worker1": 25.0,
            "node_memory_pct_worker1": 40.0,
            "node_cpu_pct_worker2": 25.0,
            "node_memory_pct_worker2": 40.0,
        },
        "supporting_metrics": {
            "node_cpu_steal_pct_worker1": 0.0,
            "node_cpu_steal_pct_worker2": 0.0,
            "monitor_cpu_cores_prometheus": 0.02,
            "monitor_memory_mib_prometheus": 150.0,
            "monitor_cpu_cores_node_exporter": 0.005,
            "monitor_memory_mib_node_exporter": 20.0,
            "control_plane_cpu_cores": 0.15,
            "control_plane_memory_mib": 300.0,
        },
        "metrics_at_epoch": ended_ns / 1e9,
    }


# --------------------------------------------------------------------------
# fake backend
# --------------------------------------------------------------------------
class FakeBackend(Backend):
    def __init__(self, design: Any) -> None:
        self.design = design
        self.calls: list[tuple[Any, ...]] = []
        self.window_specs: list[WindowSpec] = []
        # Remaining failures before a healthy result; decremented on each use.
        self.fail_windows: dict[tuple[str, str], int] = defaultdict(int)
        self.fail_probe_cases: dict[str, int] = defaultdict(int)
        self.fail_validity_cases: dict[str, int] = defaultdict(int)
        self.invalid_state_cases: dict[str, int] = defaultdict(int)
        self.raise_on_window = 0
        self.orchestrator_error_on_window = 0
        self.interrupt_on_first_window = False
        self.bad_chrony_remaining = 0
        self.cooldown_error = False
        self._time_slot = 0

    # -- lifecycle ------------------------------------------------------
    def preflight(self) -> dict[str, Any]:
        self.calls.append(("preflight",))
        return {"cluster": True}

    def reconcile_case(self, case_id: str) -> None:
        self.calls.append(("reconcile_case", case_id))

    def collect_snapshot(self, out_dir: Path, *, run_id: str, case_id: str) -> dict[str, Any]:
        self.calls.append(("collect_snapshot", run_id, case_id))
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "pods.json").write_text("{}", encoding="utf-8")
        return make_cluster_state(self.design.case(case_id))

    def observe_cluster_state(self) -> dict[str, Any]:
        self.calls.append(("observe_cluster_state",))
        case_id = next(
            (call[1] for call in reversed(self.calls) if call[0] == "reconcile_case"), None
        )
        case = self.design.case(case_id) if case_id else None
        return make_cluster_state(case) if case else {}

    def run_connectivity_probes(self, case_id: str) -> dict[str, Any]:
        self.calls.append(("run_connectivity_probes", case_id))
        case = self.design.case(case_id)
        fail = self.fail_probe_cases[case_id] > 0
        if fail:
            self.fail_probe_cases[case_id] -= 1
        return make_g2_evidence(case, fail=fail)

    def run_validity_probes(
        self, case_id: str, *, run_id: str, count: int, interval_s: float
    ) -> dict[str, Any]:
        self.calls.append(("run_validity_probes", case_id, run_id, count, interval_s))
        case = self.design.case(case_id)
        missing = 0
        if self.fail_validity_cases[case_id] > 0:
            self.fail_validity_cases[case_id] -= 1
            missing = 1
        return make_validity(case, run_id, count, missing=missing)

    def run_window(self, spec: WindowSpec, window_path: Path) -> dict[str, Any]:
        self.calls.append(("run_window", spec.case_id, spec.window_id))
        self.window_specs.append(spec)
        if self.interrupt_on_first_window:
            self.interrupt_on_first_window = False
            raise KeyboardInterrupt("simulated operator interrupt")
        if self.orchestrator_error_on_window > 0:
            self.orchestrator_error_on_window -= 1
            raise RuntimeError("simulated orchestrator bug")
        if self.raise_on_window > 0:
            self.raise_on_window -= 1
            raise BackendError("API server unreachable")
        self._time_slot += 1
        start_ns = BASE_NS + self._time_slot * HOUR_NS
        fail = self.fail_windows[(spec.case_id, spec.window_id)] > 0
        if fail:
            self.fail_windows[(spec.case_id, spec.window_id)] -= 1
        qps = 10.0 if fail else spec.qps_target  # far outside the +/-5% tolerance
        bad_chrony = False
        if self.bad_chrony_remaining > 0:
            self.bad_chrony_remaining -= 1
            bad_chrony = True
        evidence = make_window_evidence(
            spec, start_ns=start_ns, qps=qps, bad_chrony=bad_chrony
        )
        case = self.design.case(spec.case_id)
        if case.runtime != "none":
            ended_ns = evidence["ended_at_ns"]
            events = []
            for record in evidence["generator_records"]:
                ts = min(record["emit_before_ns"] + 5_000_000, ended_ns)
                events.append(tool_line(case.runtime, record["nonce"], ts))
            evidence["tool_events"] = events
        return evidence

    def wait_quiescence(self, *, quiescence_seconds: float, max_wait_seconds: float) -> dict[str, Any]:
        self.calls.append(("wait_quiescence", quiescence_seconds, max_wait_seconds))
        return {"stabilized": True, "reason": None}

    def cooldown(self, seconds: float) -> None:
        self.calls.append(("cooldown", seconds))
        if self.cooldown_error:
            raise BackendError("cooldown probe failed")

    def close(self) -> None:
        self.calls.append(("close",))


# --------------------------------------------------------------------------
# tests
# --------------------------------------------------------------------------
class RunnerTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.design = load_design()

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.data = self.root / "data"
        self.settings = build_settings(
            self.design,
            kind="pilot",
            data_root=self.data,
            master_seed="test-seed",
            load_overrides=dict(PILOT_LOADS),
        )
        self.sleeps: list[float] = []
        self.now_ns = 1_790_500_000_000_000_000
        self.block_path = self.data / "raw" / "blocks" / "block-001"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def make_runner(self, backend: Backend, settings: Any = None, **overrides: Any) -> Runner:
        kwargs: dict[str, Any] = {
            "clock": lambda: self.now_ns,
            "sleep": self.sleeps.append,
            "git_commit": "abc123",
            "orchestrator_version": "test-orch",
        }
        kwargs.update(overrides)
        return Runner(self.design, settings or self.settings, backend, self.data, **kwargs)

    def planned_first_block(self, *, window_order: str = "inter-first") -> dict[str, Any]:
        return plan_main_block(
            self.design,
            block_index=1,
            master_seed=self.settings.master_seed,
            window_order=window_order,
            kind="pilot",
            orchestrator_version="test-orch",
            git_commit="abc123",
            started_at_ns=self.now_ns,
        )

    def read_run(self, run_dir: str | Path) -> dict[str, Any]:
        return json.loads((Path(run_dir) / "run.json").read_text(encoding="utf-8"))

    def read_json(self, path: Path) -> Any:
        return json.loads(path.read_text(encoding="utf-8"))


class FullBlockTests(RunnerTestBase):
    def test_full_block_valid(self) -> None:
        backend = FakeBackend(self.design)
        runner = self.make_runner(backend)
        summary = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")

        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["block_id"], "block-001")
        self.assertEqual(summary["family"], "main")
        self.assertEqual(len(summary["runs"]), 6)
        for run in summary["runs"]:
            self.assertEqual(run["status"], "valid")
            self.assertEqual(run["attempts_used"], 1)
            self.assertEqual(run["failed_gates"], [])

        plan = self.read_json(self.block_path / "block.json")
        expected_plan = self.planned_first_block()
        self.assertEqual(plan, expected_plan)
        self.assertEqual([r["case_id"] for r in summary["runs"]], plan["case_order"])
        self.assertEqual(sorted(plan["case_order"]), sorted(self.design.case_ids))

        block_state = self.read_json(self.block_path / "block-state.json")
        self.assertEqual(block_state["status"], "completed")
        self.assertIsNotNone(block_state["completed_at_ns"])

        for planned in plan["runs"]:
            case = self.design.case(planned["case_id"])
            run_path = self.block_path / planned["run_dir"]
            record = self.read_run(run_path)
            self.assertEqual(record["status"], "valid")
            self.assertEqual(record["run_id"], planned["run_id"])
            self.assertEqual(record["case_id"], planned["case_id"])
            self.assertEqual(record["block_id"], "block-001")
            self.assertEqual(record["attempt"], 1)
            self.assertEqual(record["attempts_used"], 1)
            self.assertEqual(record["failed_gates"], [])
            self.assertEqual(record["failure_reasons"], [])
            self.assertEqual(record["orchestrator_version"], "test-orch")
            self.assertEqual(record["git_commit"], "abc123")
            self.assertEqual(record["settings"]["loads"]["QPS_inter"], 60.0)
            self.assertEqual(record["window_order"], "inter-first")
            self.assertEqual(record["snapshot_ref"], "snapshot/cluster-state.json")
            self.assertEqual(len(record["placements"]), len(PLACEMENT_PLAN))
            self.assertTrue((run_path / "snapshot" / "cluster-state.json").is_file())
            self.assertTrue((run_path / "snapshot" / "pods.json").is_file())
            self.assertTrue(record["gates"]["pre"]["G1"]["passed"])
            self.assertTrue(record["gates"]["pre"]["G2"]["passed"])
            self.assertTrue(record["gates"]["pre"]["G6"]["passed"])
            self.assertTrue(record["gates"]["post"]["G1"]["passed"])
            self.assertTrue(record["gates"]["post"]["G6"]["passed"])
            self.assertEqual(len(record["windows"]), 2)

            expected_states = ["reconcile", "snapshot", "gate_pre"]
            if case.runtime != "none":
                expected_states.append("validity_probes")
                self.assertTrue((run_path / "validity" / "validity.json").is_file())
                self.assertTrue(record["gates"]["validity_probes"]["passed"])
            else:
                self.assertIsNone(record["gates"]["validity_probes"])
                self.assertFalse((run_path / "validity").exists())
            expected_states += [
                "window_inter",
                "quiescence",
                "window_intra",
                "post_checks",
                "collect",
                "cooldown",
            ]
            self.assertEqual([e["state"] for e in record["state_history"]], expected_states)
            for entry in record["state_history"]:
                self.assertIsNotNone(entry["ended_at_ns"], entry["state"])

            expected_order = {w: i for i, w in enumerate(("inter", "intra"), start=1)}
            for window_id, qps_target, target_url, topology in (
                ("inter", 60.0, "http://web-w2.tenant-a.svc.cluster.local/", "inter-node"),
                ("intra", 40.0, "http://web-w1.tenant-a.svc.cluster.local/", "intra-node"),
            ):
                window_path = run_path / window_id
                for name in ("window.json", "fortio.json", "generator.jsonl", "metrics.json"):
                    self.assertTrue((window_path / name).is_file(), f"{window_path / name}")
                doc = self.read_json(window_path / "window.json")
                self.assertEqual(doc["status"], "valid")
                self.assertEqual(doc["window_id"], window_id)
                self.assertEqual(doc["case_id"], planned["case_id"])
                self.assertEqual(doc["order_in_run"], expected_order[window_id])
                self.assertEqual(doc["qps_target"], qps_target)
                self.assertEqual(doc["target_url"], target_url)
                self.assertEqual(doc["topology"], topology)
                self.assertEqual(doc["attempt"], 1)
                self.assertTrue(doc["gates"]["G4"]["passed"])
                self.assertTrue(doc["gates"]["G5"]["passed"])
                self.assertAlmostEqual(doc["fortio"]["p95_ms"], 8.0)
                self.assertAlmostEqual(doc["fortio"]["p50_ms"], 2.0)
                self.assertAlmostEqual(doc["fortio"]["p95_ms"], dto_p95 := 8.0)
                self.assertEqual(doc["fortio"]["ok_requests"], int(round(qps_target * 120)))
                self.assertEqual(len(doc["metrics"]), 10)
                self.assertEqual(len(doc["supporting_metrics"]), 8)
                self.assertAlmostEqual(doc["supporting_metrics"]["monitor_cpu_cores_prometheus"], 0.02)
                raw_metrics = self.read_json(window_path / "metrics.json")
                self.assertEqual(raw_metrics["run_id"], planned["run_id"])
                self.assertEqual(raw_metrics["block_id"], "block-001")
                self.assertEqual(raw_metrics["case_id"], planned["case_id"])
                self.assertEqual(raw_metrics["window_id"], window_id)
                self.assertEqual(raw_metrics["topology"], topology)
                self.assertEqual(raw_metrics["phase"], "main")
                self.assertEqual(raw_metrics["attempt"], 1)
                self.assertEqual(raw_metrics["measurement_seconds"], 120.0)
                self.assertEqual(raw_metrics["started_at_ns"], doc["started_at_ns"])
                self.assertEqual(raw_metrics["ended_at_ns"], doc["ended_at_ns"])
                self.assertEqual(raw_metrics["metrics_at_epoch"], doc["ended_at_ns"] / 1e9)
                self.assertEqual(set(raw_metrics["queries"]), set(raw_metrics["metrics"]))
                self.assertEqual(
                    set(raw_metrics["supporting_queries"]),
                    set(raw_metrics["supporting_metrics"]),
                )
                self.assertEqual(len(raw_metrics["supporting_queries"]), 8)
                self.assertIsNotNone(raw_metrics["headroom"])
                self.assertEqual(raw_metrics["headroom"], doc["headroom"])
                lines = (window_path / "generator.jsonl").read_text(encoding="utf-8").strip().splitlines()
                self.assertEqual(len(lines), 1200)
                summary_row = record["windows"][window_id]
                self.assertEqual(summary_row["status"], "valid")
                self.assertAlmostEqual(summary_row["latency_p95_ms"], 8.0)
                self.assertEqual(summary_row["events_emitted"], 1200)
                self.assertAlmostEqual(summary_row["event_rate_achieved"], 10.0)

                if case.runtime != "none":
                    self.assertTrue((window_path / "tool-events.jsonl").is_file())
                    det = self.read_json(window_path / "detections.json")
                    self.assertEqual(det["emitted"], 1200)
                    self.assertEqual(det["matched_unique"], 1200)
                    self.assertEqual(det["loss_pct"], 0.0)
                    self.assertEqual(det["fp_count"], 0)
                    self.assertAlmostEqual(det["latency_p50_ms"], 5.0)
                    self.assertAlmostEqual(det["latency_p95_ms"], 5.0)
                    self.assertEqual(summary_row["events_matched"], 1200)
                else:
                    self.assertFalse((window_path / "tool-events.jsonl").exists())
                    self.assertFalse((window_path / "detections.json").exists())
                    self.assertIsNone(summary_row["detections"] if "detections" in summary_row else None)
                    self.assertIsNone(summary_row["events_matched"])
            self.assertFalse((run_path / "attempts").exists())

        # Backend call counts across the whole block.
        call_names = [c[0] for c in backend.calls]
        self.assertEqual(call_names.count("reconcile_case"), 6)
        self.assertEqual(call_names.count("collect_snapshot"), 6)
        self.assertEqual(call_names.count("run_connectivity_probes"), 6)
        self.assertEqual(call_names.count("observe_cluster_state"), 6)
        self.assertEqual(call_names.count("run_validity_probes"), 4)
        self.assertEqual(call_names.count("run_window"), 12)
        self.assertEqual(call_names.count("wait_quiescence"), 6)
        self.assertEqual(call_names.count("cooldown"), 6)
        # Quiescence parameters come from the matrix window settings.
        self.assertEqual(
            [c for c in backend.calls if c[0] == "wait_quiescence"][0],
            ("wait_quiescence", 60.0, 180.0),
        )
        self.assertEqual(
            [c for c in backend.calls if c[0] == "cooldown"][0], ("cooldown", 30.0)
        )

    def test_intra_first_window_order_and_specs(self) -> None:
        backend = FakeBackend(self.design)
        runner = self.make_runner(backend)
        summary = runner.run_main_block(block_index=1, kind="pilot", window_order="intra-first")
        self.assertEqual(summary["status"], "completed")
        plan = self.planned_first_block(window_order="intra-first")
        first = plan["runs"][0]

        run_path = self.block_path / first["run_dir"]
        record = self.read_run(run_path)
        self.assertEqual(record["window_order"], "intra-first")
        self.assertEqual(record["windows"]["intra"]["order_in_run"], 1)
        self.assertEqual(record["windows"]["inter"]["order_in_run"], 2)

        # Execution order: intra before inter for the first run.
        case = self.design.case(first["case_id"])
        self.assertEqual(
            [(s.case_id, s.window_id) for s in backend.window_specs[:2]],
            [(first["case_id"], "intra"), (first["case_id"], "inter")],
        )
        intra = backend.window_specs[0]
        inter = backend.window_specs[1]
        self.assertEqual(intra.window_id, "intra")
        self.assertEqual(intra.topology, "intra-node")
        self.assertEqual(intra.target_url, "http://web-w1.tenant-a.svc.cluster.local/")
        self.assertEqual(intra.qps_target, 40.0)
        self.assertEqual(intra.connections, 4)
        self.assertEqual(intra.event_rate_target, 10.0)
        self.assertEqual(intra.warmup_seconds, 60.0)
        self.assertEqual(intra.measurement_seconds, 120.0)
        self.assertEqual(intra.phase, "main")
        self.assertEqual(intra.order_in_run, 1)
        self.assertEqual(inter.topology, "inter-node")
        self.assertEqual(inter.target_url, "http://web-w2.tenant-a.svc.cluster.local/")
        self.assertEqual(inter.qps_target, 60.0)
        self.assertEqual(inter.connections, 8)
        self.assertEqual(inter.order_in_run, 2)
        self.assertEqual(intra.run_id, first["run_id"])
        self.assertEqual(intra.block_id, "block-001")
        self.assertEqual(intra.case_id, case.id)

    def test_completed_block_resume_is_noop(self) -> None:
        backend = FakeBackend(self.design)
        runner = self.make_runner(backend)
        first = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        calls_before = len(backend.calls)
        second = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(second["status"], "completed")
        self.assertEqual(second["runs"], first["runs"])
        self.assertEqual(len(backend.calls), calls_before)

    def test_cooldown_backend_error_is_not_fatal(self) -> None:
        backend = FakeBackend(self.design)
        backend.cooldown_error = True
        runner = self.make_runner(backend)
        plan = self.planned_first_block()
        first = plan["runs"][0]
        # Only the first cooldown fails; keep the rest clean.
        original_cooldown = backend.cooldown

        def flaky_cooldown(seconds: float) -> None:
            original_cooldown(seconds)
            backend.cooldown_error = False

        backend.cooldown = flaky_cooldown  # type: ignore[method-assign]
        summary = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "completed")
        record = self.read_run(self.block_path / first["run_dir"])
        self.assertEqual(record["status"], "valid")
        cooldown_entry = next(e for e in record["state_history"] if e["state"] == "cooldown")
        self.assertEqual(cooldown_entry["status"], "warning")
        self.assertIn("cooldown probe failed", cooldown_entry["detail"])

    def test_event_rate_achieved_uses_measurement_seconds_not_elapsed(self) -> None:
        class ExtendedSettleBackend(FakeBackend):
            """Adds post-window settle slack to ended_at_ns (as the real backend does)."""

            def run_window(self, spec: WindowSpec, window_path: Path) -> dict[str, Any]:
                evidence = super().run_window(spec, window_path)
                evidence["ended_at_ns"] += 1_500_000_000
                evidence["metrics_at_epoch"] = evidence["ended_at_ns"] / 1e9
                return evidence

        backend = ExtendedSettleBackend(self.design)
        runner = self.make_runner(backend)
        summary = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "completed")
        for run in summary["runs"]:
            self.assertEqual(run["status"], "valid")
        plan = self.read_json(self.block_path / "block.json")
        for planned in plan["runs"]:
            run_path = self.block_path / planned["run_dir"]
            record = self.read_run(run_path)
            for window_id in ("inter", "intra"):
                row = record["windows"][window_id]
                elapsed_s = (row["ended_at_ns"] - row["started_at_ns"]) / 1e9
                self.assertAlmostEqual(elapsed_s, 121.5)
                self.assertEqual(row["events_emitted"], 1200)
                # 1200 events / 120 s measurement = 10.0, not 1200 / 121.5.
                self.assertAlmostEqual(row["event_rate_achieved"], 10.0)
                window_doc = self.read_json(run_path / window_id / "window.json")
                self.assertTrue(window_doc["gates"]["G5"]["passed"])
                self.assertAlmostEqual(
                    window_doc["gates"]["G5"]["evidence"]["event_rate_achieved"], 10.0
                )


class RetryTests(RunnerTestBase):
    def test_g5_failure_retried_and_archived(self) -> None:
        backend = FakeBackend(self.design)
        plan = self.planned_first_block()
        first = plan["runs"][0]
        backend.fail_windows[(first["case_id"], "inter")] = 1
        runner = self.make_runner(backend)

        summary = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["runs"][0]["status"], "valid")
        self.assertEqual(summary["runs"][0]["attempts_used"], 2)
        self.assertTrue(all(r["attempts_used"] == 1 for r in summary["runs"][1:]))

        run_path = self.block_path / first["run_dir"]
        record = self.read_run(run_path)
        self.assertEqual(record["status"], "valid")
        self.assertEqual(record["attempt"], 2)
        self.assertEqual(record["attempts_used"], 2)
        self.assertEqual(len(record["attempts"]), 2)
        self.assertEqual(record["attempts"][0]["status"], RUN_INVALID)
        self.assertEqual(record["attempts"][0]["failed_gates"], ["G5"])
        self.assertEqual(record["attempts"][0]["archived_to"], "attempts/attempt-01")
        self.assertEqual(record["attempts"][1]["status"], RUN_VALID)
        self.assertNotIn("archived_to", record["attempts"][1])

        archive = run_path / "attempts" / "attempt-01"
        self.assertTrue((archive / "run.json").is_file())
        self.assertTrue((archive / "snapshot" / "cluster-state.json").is_file())
        self.assertTrue((archive / "inter" / "window.json").is_file())
        self.assertFalse((archive / "intra").exists())  # run stopped after the failed window
        archived = self.read_json(archive / "run.json")
        self.assertEqual(archived["status"], "invalid")
        self.assertEqual(archived["failed_gates"], ["G5"])
        self.assertEqual(archived["attempt"], 1)
        self.assertTrue(any("G5:" in reason for reason in archived["failure_reasons"]))

        # The fresh attempt artifacts live at the top level.
        doc = self.read_json(run_path / "inter" / "window.json")
        self.assertEqual(doc["status"], "valid")
        self.assertEqual(doc["attempt"], 2)
        self.assertTrue((run_path / "intra" / "window.json").is_file())
        # Backoff slept once with the candidate constant.
        self.assertEqual(self.sleeps, [RETRY_BACKOFF_SECONDS])
        # 12 windows for six valid runs + 1 failed window attempt.
        self.assertEqual(len(backend.window_specs), 13)

    def test_exhausted_retries_fail_the_block(self) -> None:
        backend = FakeBackend(self.design)
        plan = self.planned_first_block()
        first = plan["runs"][0]
        backend.fail_windows[(first["case_id"], "inter")] = 5
        runner = self.make_runner(backend)

        summary = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "failed")
        self.assertEqual(summary["runs"][0]["status"], "invalid")
        self.assertEqual(summary["runs"][0]["attempts_used"], 3)
        self.assertEqual(summary["runs"][0]["failed_gates"], ["G5"])
        self.assertTrue(all(r["status"] == "pending" for r in summary["runs"][1:]))

        run_path = self.block_path / first["run_dir"]
        record = self.read_run(run_path)
        self.assertEqual(record["status"], "invalid")
        self.assertEqual(record["failed_gates"], ["G5"])
        self.assertEqual(record["attempts_used"], 3)
        self.assertEqual(len(record["attempts"]), 3)
        self.assertEqual(record["attempts"][0]["archived_to"], "attempts/attempt-01")
        self.assertEqual(record["attempts"][1]["archived_to"], "attempts/attempt-02")
        self.assertNotIn("archived_to", record["attempts"][2])
        self.assertTrue((run_path / "attempts" / "attempt-01" / "run.json").is_file())
        self.assertTrue((run_path / "attempts" / "attempt-02" / "run.json").is_file())
        self.assertTrue((run_path / "inter" / "window.json").is_file())
        self.assertEqual(self.sleeps, [RETRY_BACKOFF_SECONDS, RETRY_BACKOFF_SECONDS])

        block_state = self.read_json(self.block_path / "block-state.json")
        self.assertEqual(block_state["status"], "failed")
        self.assertEqual(block_state["failed_run_id"], first["run_id"])
        incidents = [
            json.loads(line)
            for line in (self.block_path / "incidents.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["type"], "block_failed")
        self.assertEqual(incidents[0]["run_id"], first["run_id"])
        self.assertEqual(incidents[0]["run_status"], "invalid")
        self.assertEqual(incidents[0]["failed_gates"], ["G5"])
        # The block stopped after the failed run: only 3 windows were attempted.
        self.assertEqual(len(backend.window_specs), 3)

        # Resuming the failed block is a no-op with no duplicate incident.
        calls_before = len(backend.calls)
        again = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(again["status"], "failed")
        self.assertEqual(len(backend.calls), calls_before)
        incidents_after = (self.block_path / "incidents.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(incidents_after), 1)

    def test_g2_failure_retried(self) -> None:
        backend = FakeBackend(self.design)
        plan = self.planned_first_block()
        target = plan["runs"][2]
        backend.fail_probe_cases[target["case_id"]] = 1
        runner = self.make_runner(backend)

        summary = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["runs"][2]["status"], "valid")
        self.assertEqual(summary["runs"][2]["attempts_used"], 2)

        run_path = self.block_path / target["run_dir"]
        archive = run_path / "attempts" / "attempt-01"
        archived = self.read_json(archive / "run.json")
        self.assertEqual(archived["status"], "invalid")
        self.assertEqual(archived["failed_gates"], ["G2"])
        self.assertFalse((archive / "inter").exists())
        self.assertFalse((archive / "validity").exists())
        record = self.read_run(run_path)
        self.assertEqual(record["status"], "valid")
        self.assertEqual(record["attempts_used"], 2)
        self.assertEqual(self.sleeps, [RETRY_BACKOFF_SECONDS])

    def test_g3_failure_retried(self) -> None:
        backend = FakeBackend(self.design)
        plan = self.planned_first_block()
        target = next(
            run for run in plan["runs"] if self.design.case(run["case_id"]).runtime != "none"
        )
        backend.fail_validity_cases[target["case_id"]] = 1
        runner = self.make_runner(backend)

        summary = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "completed")
        index = plan["runs"].index(target)
        self.assertEqual(summary["runs"][index]["status"], "valid")
        self.assertEqual(summary["runs"][index]["attempts_used"], 2)

        run_path = self.block_path / target["run_dir"]
        archive = run_path / "attempts" / "attempt-01"
        archived = self.read_json(archive / "run.json")
        self.assertEqual(archived["status"], "invalid")
        self.assertEqual(archived["failed_gates"], ["G3"])
        self.assertTrue((archive / "validity" / "validity.json").is_file())
        self.assertFalse((archive / "inter").exists())
        self.assertEqual(self.read_run(run_path)["status"], "valid")

    def test_g6_failure_retried(self) -> None:
        backend = FakeBackend(self.design)
        plan = self.planned_first_block()
        target = plan["runs"][1]
        backend.invalid_state_cases[target["case_id"]] = 1
        case = self.design.case(target["case_id"])

        original_snapshot = backend.collect_snapshot

        def snapshot_with_extra_policy(out_dir: Path, *, run_id: str, case_id: str) -> dict[str, Any]:
            state = original_snapshot(out_dir, run_id=run_id, case_id=case_id)
            if backend.invalid_state_cases.get(case_id, 0) > 0:
                backend.invalid_state_cases[case_id] -= 1
                for namespace in TENANT_NAMESPACES:
                    if "stray-policy" not in state["network_policies"][namespace]:
                        state["network_policies"][namespace].append("stray-policy")
            return state

        backend.collect_snapshot = snapshot_with_extra_policy  # type: ignore[method-assign]
        runner = self.make_runner(backend)
        summary = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["runs"][1]["attempts_used"], 2)
        run_path = self.block_path / target["run_dir"]
        archived = self.read_json(run_path / "attempts" / "attempt-01" / "run.json")
        self.assertEqual(archived["failed_gates"], ["G6"])
        self.assertTrue(any("G6:" in reason for reason in archived["failure_reasons"]))
        self.assertEqual(self.read_run(run_path)["status"], "valid")
        self.assertIsNotNone(case)

    def test_g4_failure_invalidates_and_retries(self) -> None:
        backend = FakeBackend(self.design)
        backend.bad_chrony_remaining = 1
        plan = self.planned_first_block()
        first = plan["runs"][0]
        runner = self.make_runner(backend)

        summary = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["runs"][0]["attempts_used"], 2)
        run_path = self.block_path / first["run_dir"]
        archived = self.read_json(run_path / "attempts" / "attempt-01" / "run.json")
        self.assertEqual(archived["status"], "invalid")
        self.assertEqual(archived["failed_gates"], ["G4"])
        archived_window = self.read_json(
            run_path / "attempts" / "attempt-01" / "inter" / "window.json"
        )
        self.assertFalse(archived_window["gates"]["G4"]["passed"])
        self.assertTrue(archived_window["gates"]["G5"]["passed"])

    def test_first_failure_retry_limit_counts_per_case(self) -> None:
        # Two consecutive failures then success on attempt 3 (the maximum).
        backend = FakeBackend(self.design)
        plan = self.planned_first_block()
        second = plan["runs"][1]
        backend.fail_windows[(second["case_id"], "intra")] = 2
        runner = self.make_runner(backend)
        summary = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["runs"][1]["attempts_used"], 3)
        record = self.read_run(self.block_path / second["run_dir"])
        self.assertEqual(record["status"], "valid")
        self.assertEqual(len(record["attempts"]), 3)
        self.assertEqual(
            [a["status"] for a in record["attempts"]], ["invalid", "invalid", "valid"]
        )
        self.assertTrue((self.block_path / second["run_dir"] / "attempts" / "attempt-01").is_dir())
        self.assertTrue((self.block_path / second["run_dir"] / "attempts" / "attempt-02").is_dir())
        self.assertEqual(self.sleeps, [RETRY_BACKOFF_SECONDS, RETRY_BACKOFF_SECONDS])


class FailureAndResumeTests(RunnerTestBase):
    def test_infrastructure_failure_is_terminal_for_block(self) -> None:
        backend = FakeBackend(self.design)
        plan = self.planned_first_block()
        first = plan["runs"][0]
        backend.raise_on_window = 1
        runner = self.make_runner(backend)

        summary = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "failed")
        self.assertEqual(summary["runs"][0]["status"], "failed")
        self.assertEqual(summary["runs"][1]["status"], "pending")

        run_path = self.block_path / first["run_dir"]
        record = self.read_run(run_path)
        self.assertEqual(record["status"], "failed")
        self.assertEqual(record["failure_class"], "infrastructure")
        self.assertEqual(record["failed_gates"], [])
        self.assertIn("API server unreachable", record["failure_reasons"][0])
        self.assertEqual(record["attempts_used"], 1)
        self.assertEqual(len(record["attempts"]), 1)
        self.assertEqual(record["attempts"][0]["status"], "failed")
        self.assertFalse((run_path / "attempts").exists())
        self.assertTrue((run_path / "snapshot" / "cluster-state.json").is_file())
        self.assertEqual(self.sleeps, [])  # no retry backoff on infrastructure failure

        block_state = self.read_json(self.block_path / "block-state.json")
        self.assertEqual(block_state["status"], "failed")
        incidents = (self.block_path / "incidents.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(incidents), 1)

        # A failed block with a terminal failed run is not re-executed on resume.
        calls_before = len(backend.calls)
        again = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(again["status"], "failed")
        self.assertEqual(len(backend.calls), calls_before)
        self.assertEqual(
            len((self.block_path / "incidents.jsonl").read_text(encoding="utf-8").splitlines()), 1
        )

    def test_orchestrator_error_halts_and_resumes_after_fix(self) -> None:
        backend = FakeBackend(self.design)
        plan = self.planned_first_block()
        first = plan["runs"][0]
        backend.orchestrator_error_on_window = 1
        runner = self.make_runner(backend)

        with self.assertRaises(RunnerError) as ctx:
            runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertIn("simulated orchestrator bug", str(ctx.exception))

        run_path = self.block_path / first["run_dir"]
        record = self.read_run(run_path)
        self.assertEqual(record["status"], "failed")
        self.assertEqual(record["failure_class"], "orchestrator")
        self.assertIn("RuntimeError", record["failure_reasons"][0])
        self.assertEqual(len(record["attempts"]), 1)
        self.assertEqual(record["attempts"][0]["failure_class"], "orchestrator")

        block_state = self.read_json(self.block_path / "block-state.json")
        self.assertEqual(block_state["status"], "failed")
        self.assertEqual(block_state["failed_run_id"], first["run_id"])
        incidents = [
            json.loads(line)
            for line in (self.block_path / "incidents.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["reason"], "orchestrator error; see run.json")

        # Fix the bug (backend no longer raises) and resume the same block.
        resume_runner = self.make_runner(backend)
        summary = resume_runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["runs"][0]["status"], "valid")
        self.assertEqual(summary["runs"][0]["attempts_used"], 2)
        self.assertTrue(all(r["status"] == "valid" for r in summary["runs"]))

        archive = run_path / "attempts" / "attempt-01"
        archived = self.read_json(archive / "run.json")
        self.assertEqual(archived["status"], "failed")
        self.assertEqual(archived["failure_class"], "orchestrator")
        final = self.read_run(run_path)
        self.assertEqual(final["status"], "valid")
        self.assertEqual(final["attempts_used"], 2)
        self.assertEqual(len(final["attempts"]), 2)
        self.assertEqual(final["attempts"][0]["failure_class"], "orchestrator")
        self.assertEqual(final["attempts"][1]["status"], "valid")
        self.assertEqual(self.read_json(self.block_path / "block-state.json")["status"], "completed")

    def test_crash_interrupted_attempt_is_archived_on_resume(self) -> None:
        backend = FakeBackend(self.design)
        plan = self.planned_first_block()
        first = plan["runs"][0]
        backend.interrupt_on_first_window = True
        runner = self.make_runner(backend)

        with self.assertRaises(KeyboardInterrupt):
            runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")

        run_path = self.block_path / first["run_dir"]
        record = self.read_run(run_path)
        self.assertEqual(record["status"], "in_progress")
        self.assertEqual(record["attempts_used"], 1)
        self.assertEqual(record["state_history"][-1]["state"], "window_inter")
        self.assertIsNone(record["state_history"][-1]["ended_at_ns"])
        self.assertEqual(self.read_json(self.block_path / "block-state.json")["status"], "in_progress")
        self.assertFalse((run_path / "attempts").exists())

        # Resume with a fresh runner (same data directory, no cluster state lost).
        resume_runner = self.make_runner(backend)
        summary = resume_runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["runs"][0]["status"], "valid")
        self.assertEqual(summary["runs"][0]["attempts_used"], 2)
        self.assertTrue(all(r["status"] == "valid" for r in summary["runs"]))

        archive = run_path / "attempts" / "attempt-01"
        archived = self.read_json(archive / "run.json")
        self.assertEqual(archived["status"], "in_progress")
        self.assertTrue((archive / "snapshot" / "cluster-state.json").is_file())
        final = self.read_run(run_path)
        self.assertEqual(final["status"], "valid")
        self.assertEqual(final["attempt"], 2)
        self.assertEqual(len(final["attempts"]), 2)
        self.assertEqual(final["attempts"][0]["failure_class"], "interrupted")
        self.assertEqual(final["attempts"][0]["archived_to"], "attempts/attempt-01")
        self.assertEqual(final["attempts"][0]["failed_gates"], ["interrupted"])
        self.assertEqual(final["attempts"][1]["status"], "valid")
        self.assertEqual(self.sleeps, [RETRY_BACKOFF_SECONDS])
        # Second attempt produced fresh top-level artifacts.
        self.assertEqual(self.read_json(run_path / "inter" / "window.json")["attempt"], 2)

    def test_recover_history_when_run_json_was_already_archived(self) -> None:
        # Simulate an interruption between archiving attempt 1 and starting
        # attempt 2: no top-level run.json, only attempts/attempt-01/run.json.
        plan = self.planned_first_block()
        self.block_path.mkdir(parents=True, exist_ok=True)
        write_json(self.block_path / "block.json", plan)
        first = plan["runs"][0]
        run_path = self.block_path / first["run_dir"]
        archive = run_path / "attempts" / "attempt-01"
        write_json(
            archive / "run.json",
            {
                "run_id": first["run_id"],
                "block_id": "block-001",
                "block_index": 1,
                "run_index": first["run_index"],
                "case_id": first["case_id"],
                "status": "invalid",
                "failure_class": "invalid_run",
                "attempt": 1,
                "attempts_used": 1,
                "failed_gates": ["G5"],
                "failure_reasons": ["G5: archived reason"],
                "attempts": [
                    {
                        "attempt": 1,
                        "status": "invalid",
                        "failure_class": "invalid_run",
                        "failed_gates": ["G5"],
                        "failure_reasons": ["G5: archived reason"],
                        "archived_to": "attempts/attempt-01",
                    }
                ],
                "timestamps": {"started_at_ns": 1, "finished_at_ns": 2},
            },
        )
        (archive / "inter").mkdir(parents=True, exist_ok=True)

        backend = FakeBackend(self.design)
        runner = self.make_runner(backend)
        summary = runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["runs"][0]["status"], "valid")
        self.assertEqual(summary["runs"][0]["attempts_used"], 2)
        record = self.read_run(run_path)
        self.assertEqual(record["status"], "valid")
        self.assertEqual(record["attempt"], 2)
        self.assertEqual(len(record["attempts"]), 2)
        self.assertEqual(record["attempts"][0]["attempt"], 1)
        self.assertEqual(record["attempts"][0]["failed_gates"], ["G5"])
        self.assertEqual(record["attempts"][1]["status"], "valid")
        # All other runs are untouched and valid on their first attempt.
        self.assertTrue(all(r["attempts_used"] == 1 for r in summary["runs"][1:]))

    def test_retry_limit_exhausted_by_interrupted_attempts(self) -> None:
        # Three crashes on the same run consume the budget; the run ends failed.
        backend = FakeBackend(self.design)
        plan = self.planned_first_block()
        first = plan["runs"][0]
        run_path = self.block_path / first["run_dir"]
        # Two archives already exist and no top-level run.json (interrupted
        # between archiving attempt 2 and starting attempt 3).
        for number in (1, 2):
            archive = run_path / "attempts" / f"attempt-{number:02d}"
            write_json(
                archive / "run.json",
                {
                    "run_id": first["run_id"],
                    "block_id": "block-001",
                    "case_id": first["case_id"],
                    "status": "invalid",
                    "attempt": number,
                    "attempts_used": number,
                    "attempts": [{"attempt": i, "status": "invalid"} for i in range(1, number + 1)],
                },
            )
        self.block_path.mkdir(parents=True, exist_ok=True)
        write_json(self.block_path / "block.json", plan)

        # The next attempt (3) crashes immediately: budget is exhausted.
        backend.interrupt_on_first_window = True
        runner = self.make_runner(backend)
        with self.assertRaises(KeyboardInterrupt):
            runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        record = self.read_run(run_path)
        self.assertEqual(record["status"], "in_progress")
        self.assertEqual(record["attempt"], 3)

        # Resume: interrupted attempt 3 is archived; retry limit is now reached.
        resume = self.make_runner(backend)
        summary = resume.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertEqual(summary["status"], "failed")
        self.assertEqual(summary["runs"][0]["status"], "failed")
        final = self.read_run(run_path)
        self.assertEqual(final["status"], "failed")
        self.assertEqual(final["failure_class"], "interrupted")
        self.assertEqual(final["attempts_used"], 3)
        self.assertTrue((run_path / "attempts" / "attempt-03" / "run.json").is_file())
        self.assertTrue(all(r["status"] == "pending" for r in summary["runs"][1:]))


class GuardTests(RunnerTestBase):
    def test_existing_run_identity_mismatch_is_rejected(self) -> None:
        plan = self.planned_first_block()
        self.block_path.mkdir(parents=True, exist_ok=True)
        write_json(self.block_path / "block.json", plan)
        first = plan["runs"][0]
        write_json(
            self.block_path / first["run_dir"] / "run.json",
            {
                "run_id": "tampered-run",
                "case_id": first["case_id"],
                "block_id": "block-001",
                "status": "valid",
            },
        )
        backend = FakeBackend(self.design)
        runner = self.make_runner(backend)
        with self.assertRaises(RunnerError) as ctx:
            runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertIn("refusing to reuse this directory", str(ctx.exception))
        self.assertEqual(backend.calls, [])
        block_state = self.read_json(self.block_path / "block-state.json")
        self.assertEqual(block_state["status"], "failed")
        self.assertEqual(block_state["failed_run_id"], first["run_id"])

    def test_block_window_order_is_never_replanned(self) -> None:
        backend = FakeBackend(self.design)
        runner = self.make_runner(backend)
        runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        other = self.make_runner(FakeBackend(self.design))
        with self.assertRaises(RunnerError) as ctx:
            other.run_main_block(block_index=1, kind="pilot", window_order="intra-first")
        self.assertIn("never re-planned", str(ctx.exception))

    def test_master_seed_mismatch_rejected_on_resume(self) -> None:
        backend = FakeBackend(self.design)
        runner = self.make_runner(backend)
        runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        other_settings = replace(self.settings, master_seed="different-seed")
        other = self.make_runner(FakeBackend(self.design), settings=other_settings)
        with self.assertRaises(RunnerError) as ctx:
            other.run_main_block(block_index=1, kind="pilot", window_order="inter-first")
        self.assertIn("master_seed", str(ctx.exception))

    def test_kind_and_index_validation(self) -> None:
        backend = FakeBackend(self.design)
        runner = self.make_runner(backend)
        with self.assertRaises(RunnerError):
            runner.run_main_block(block_index=0, kind="pilot", window_order="inter-first")
        with self.assertRaises(RunnerError):
            runner.run_main_block(block_index=1, kind="confirmatory", window_order="inter-first")
        with self.assertRaises(RunnerError):
            runner.run_sweep_block(block_index=1)
        self.assertEqual(backend.calls, [])

    def test_confirmatory_runner_uses_frozen_settings(self) -> None:
        manifest = {
            "matrix_id": "v2-2x3",
            "master_seed": "conf-seed",
            "preregistration": {"version": "v1", "frozen": True},
            "loads": {"QPS_inter": 60, "QPS_intra": 40, "C_inter": 8, "C_intra": 4},
        }
        manifest_path = self.data / "metadata" / "experiment-manifest.json"
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        settings = build_settings(self.design, kind="confirmatory", data_root=self.data)
        self.assertTrue(settings.prereg_frozen)
        backend = FakeBackend(self.design)
        runner = self.make_runner(backend, settings=settings)
        summary = runner.run_main_block(block_index=2, kind="confirmatory", window_order="intra-first")
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["kind"], "confirmatory")
        self.assertEqual(summary["block_id"], "block-002")
        plan = self.read_json(self.data / "raw" / "blocks" / "block-002" / "block.json")
        self.assertEqual(plan["master_seed"], "conf-seed")
        self.assertEqual(plan["kind"], "confirmatory")
        record = self.read_run(self.data / "raw" / "blocks" / "block-002" / plan["runs"][0]["run_dir"])
        self.assertEqual(record["settings"]["prereg_frozen"], True)


class SweepBlockTests(RunnerTestBase):
    def _sweep_settings(self, windows: WindowSettings) -> Any:
        settings = build_settings(
            self.design,
            kind="sweep",
            data_root=self.data,
            master_seed="sweep-seed",
            load_overrides={"QPS_inter": 60, "C_inter": 8},
        )
        return replace(settings, windows=windows)

    def test_sweep_block_valid(self) -> None:
        # Short windows keep the test fast; the sweep duration formula itself is
        # covered in tests.test_settings.
        windows = WindowSettings(
            warmup_seconds=2.0,
            measurement_seconds=2.0,
            quiescence_seconds=1.0,
            quiescence_max_wait_seconds=2.0,
            cooldown_seconds=0.5,
            sweep_warmup_seconds=2.0,
            sweep_min_events=20,
        )
        settings = self._sweep_settings(windows)
        backend = FakeBackend(self.design)
        runner = self.make_runner(backend, settings=settings)

        summary = runner.run_sweep_block(block_index=1)
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["kind"], "sweep")
        self.assertEqual(summary["family"], "sweep")
        self.assertEqual(len(summary["runs"]), 12)
        self.assertTrue(all(r["status"] == "valid" and r["attempts_used"] == 1 for r in summary["runs"]))

        block_path = self.data / "raw" / "sweep" / "block-001"
        plan = self.read_json(block_path / "block.json")
        self.assertEqual(plan["window_order"], "inter-only")
        self.assertEqual(plan["kind"], "sweep")
        self.assertEqual(
            sorted(plan["rates_exec_per_s"]),
            sorted(list(self.design.sweep_rates) * len(self.design.sweep_cases)),
        )
        self.assertEqual(sorted(set(plan["rates_exec_per_s"])), [10, 50, 100, 250, 500, 1000])

        self.assertEqual(len(backend.window_specs), 12)
        for spec in backend.window_specs:
            self.assertEqual(spec.window_id, "inter")
            self.assertEqual(spec.topology, "inter-node")
            self.assertEqual(spec.target_url, "http://web-w2.tenant-a.svc.cluster.local/")
            self.assertEqual(spec.qps_target, 60.0)
            self.assertEqual(spec.connections, 8)
            self.assertEqual(spec.phase, "sweep")
            self.assertEqual(spec.warmup_seconds, 2.0)
            self.assertEqual(spec.measurement_seconds, 2.0)
            self.assertEqual(spec.order_in_run, 1)
            self.assertIn(spec.case_id, self.design.sweep_cases)
            self.assertIn(spec.event_rate_target, self.design.sweep_rates)
        self.assertEqual(
            sorted({s.event_rate_target for s in backend.window_specs}),
            sorted(float(r) for r in self.design.sweep_rates),
        )

        for planned in plan["runs"]:
            run_path = block_path / planned["run_dir"]
            record = self.read_run(run_path)
            self.assertEqual(record["status"], "valid")
            self.assertEqual(record["window_order"], "inter-only")
            self.assertEqual(list(record["windows"].keys()), ["inter"])
            self.assertEqual(record["rate_exec_per_s"], planned["rate_exec_per_s"])
            self.assertTrue((run_path / "inter" / "window.json").is_file())
            self.assertFalse((run_path / "intra").exists())
            window_doc = self.read_json(run_path / "inter" / "window.json")
            self.assertEqual(window_doc["phase"], "sweep")
            self.assertEqual(window_doc["event_rate_target"], float(planned["rate_exec_per_s"]))
            self.assertEqual(
                record["windows"]["inter"]["events_emitted"],
                int(round(planned["rate_exec_per_s"] * 2.0)),
            )

    def test_sweep_runner_requires_sweep_settings(self) -> None:
        runner = self.make_runner(FakeBackend(self.design))
        with self.assertRaises(RunnerError):
            runner.run_sweep_block(block_index=1)
        sweep_runner = self.make_runner(
            FakeBackend(self.design),
            settings=self._sweep_settings(self.settings.windows),
        )
        with self.assertRaises(RunnerError):
            sweep_runner.run_main_block(block_index=1, kind="pilot", window_order="inter-first")


if __name__ == "__main__":
    unittest.main()
