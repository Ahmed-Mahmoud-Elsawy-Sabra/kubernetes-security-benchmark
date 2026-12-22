"""Tests for bench.parity (protocol §7.3) and its session artifacts.

No Kubernetes cluster is needed: the session runs against the in-memory
``FakeBackend`` from ``tests/test_runner.py``.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from bench.layout import parity_session_dir
from bench.matrix import load_design
from bench.parity import (
    PARITY_INTERVAL_S,
    PARITY_PROBE_COUNT,
    ParityError,
    build_parity_config,
    evaluate_parity,
    run_parity_session,
)
from bench.runner import BackendError

try:  # ``unittest discover -s tests`` puts tests/ on sys.path
    from test_runner import BASE_NS, FakeBackend, tool_line
except ImportError:  # pragma: no cover - direct ``python -m unittest tests.test_parity``
    from tests.test_runner import BASE_NS, FakeBackend, tool_line

RUN_ID = "parity-falco-20261222t101530z"


def falco_line(nonce: str, ts_ns: Any, *, rule: str = "Research Python Runtime Probe") -> str:
    return json.dumps(
        {
            "rule": rule,
            "priority": "Notice",
            "time": ts_ns,
            "output": f"Notice {rule} (proc.cmdline=/usr/local/bin/python -c pass {nonce})",
            "output_fields": {"proc.cmdline": f"/usr/local/bin/python -c pass {nonce}"},
        }
    )


def make_validity(
    case: Any,
    run_id: str,
    count: int = PARITY_PROBE_COUNT,
    *,
    missing_emissions: int = 0,
    missing_tool: int = 0,
) -> dict[str, Any]:
    emitted = []
    for seq in range(1, count + 1):
        if seq > count - missing_emissions:
            continue
        emitted.append(
            {
                "run_id": run_id,
                "block_id": "",
                "case_id": "",
                "window_id": "validity",
                "topology": "validity",
                "seq": seq,
                "nonce": f"valid-{run_id}-{seq}",
                "target_rate": 1.0,
                "scheduled_ns": BASE_NS + (seq - 1) * 1_000_000_000,
                "emit_before_ns": BASE_NS + (seq - 1) * 1_000_000_000,
                "emit_after_ns": BASE_NS + (seq - 1) * 1_000_000_000 + 2_000_000,
                "node": "worker-1",
                "pod_ip": "10.244.1.50",
                "status": "emitted",
            }
        )
    events = [
        tool_line(case.runtime, f"valid-{run_id}-{seq}", BASE_NS + (seq - 1) * 1_000_000_000 + 500_000_000)
        for seq in range(1, count - missing_tool + 1)
    ]
    return {
        "tool": case.runtime,
        "tool_healthy": True,
        "tool_errors": [],
        "emitted": emitted,
        "tool_events": events,
    }


class ParityTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.design = load_design()

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.data = self.root / "data"
        self.case = self.design.case("falco")
        self.validity = make_validity(self.case, RUN_ID)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def evaluate(self, validity: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        return evaluate_parity(
            self.design, "falco", validity if validity is not None else self.validity, run_id=RUN_ID, **kwargs
        )


class ConfigTests(ParityTestBase):
    def test_runtime_case_resolved(self) -> None:
        config = build_parity_config(self.design, case_id="falco", data_root=self.data)
        self.assertEqual(config.kind, "parity")
        self.assertEqual(config.case_id, "falco")
        self.assertEqual(config.tool, "falco")
        self.assertEqual(config.probe_count, 100)
        self.assertEqual(config.interval_s, 1.0)
        self.assertEqual(config.data_root, self.data)
        payload = config.to_dict()
        self.assertEqual(payload["kind"], "parity")
        self.assertNotIn("data_root", payload)

        tetragon = build_parity_config(self.design, case_id="np-tetragon", data_root=self.data)
        self.assertEqual(tetragon.tool, "tetragon")

    def test_non_runtime_and_missing_case_rejected(self) -> None:
        for case_id in (None, "", "base", "np", "A", "unknown"):
            with self.subTest(case=case_id):
                with self.assertRaises(ParityError) as caught:
                    build_parity_config(self.design, case_id=case_id, data_root=self.data)
                self.assertIn("runtime case", str(caught.exception))

    def test_session_dir_collision_suffix(self) -> None:
        stamp = "20261222t101530z"
        first = parity_session_dir(self.data, "falco", stamp=stamp)
        second = parity_session_dir(self.data, "falco", stamp=stamp)
        self.assertEqual(first.name, f"parity-falco-{stamp}")
        self.assertEqual(second.name, f"parity-falco-{stamp}-02")
        self.assertEqual(first.parent, self.data / "raw" / "parity")


class EvaluateTests(ParityTestBase):
    def test_valid_run_attributes_every_probe(self) -> None:
        result = self.evaluate()
        self.assertTrue(result["passed"], result["reasons"])
        self.assertEqual(result["expected"], PARITY_PROBE_COUNT)
        self.assertEqual(result["emitted"], PARITY_PROBE_COUNT)
        self.assertEqual(result["attributed"], PARITY_PROBE_COUNT)
        self.assertEqual(result["missing_nonces"], [])
        self.assertEqual(result["missing_emissions"], [])
        self.assertEqual(result["duplicates"], [])
        self.assertEqual(result["misattributed"], [])
        self.assertEqual(result["unexpected_nonces"], [])
        self.assertEqual(result["parse_errors"], 0)
        self.assertEqual(result["latency_ms"]["min"], 500.0)
        self.assertEqual(result["latency_ms"]["mean"], 500.0)
        self.assertEqual(result["latency_ms"]["p50"], 500.0)
        self.assertEqual(result["latency_ms"]["p95"], 500.0)
        self.assertEqual(result["latency_ms"]["max"], 500.0)

    def test_tetragon_runtime_case_also_passes(self) -> None:
        case = self.design.case("np-tetragon")
        run_id = "parity-np-tetragon-20261222t101530z"
        result = evaluate_parity(
            self.design, case.id, make_validity(case, run_id), run_id=run_id
        )
        self.assertTrue(result["passed"], result["reasons"])
        self.assertEqual(result["tool"], "tetragon")

    def test_missing_tool_record_fails(self) -> None:
        validity = make_validity(self.case, RUN_ID, missing_tool=1)
        result = self.evaluate(validity)
        self.assertFalse(result["passed"])
        self.assertEqual(result["attributed"], PARITY_PROBE_COUNT - 1)
        self.assertEqual(result["missing_nonces"], [f"valid-{RUN_ID}-{PARITY_PROBE_COUNT}"])

    def test_missing_emission_fails(self) -> None:
        validity = make_validity(self.case, RUN_ID, missing_emissions=1)
        result = self.evaluate(validity)
        self.assertFalse(result["passed"])
        self.assertEqual(result["missing_emissions"], [f"valid-{RUN_ID}-{PARITY_PROBE_COUNT}"])
        self.assertTrue(any("missing emitted seq" in reason for reason in result["reasons"]))

    def test_zero_based_seqs_fail(self) -> None:
        validity = make_validity(self.case, RUN_ID)
        validity["emitted"] = [
            {**record, "seq": record["seq"] - 1, "nonce": f"valid-{RUN_ID}-{record['seq'] - 1}"}
            for record in validity["emitted"]
        ]
        result = self.evaluate(validity)
        self.assertFalse(result["passed"])
        self.assertTrue(any("missing emitted seq" in reason for reason in result["reasons"]))
        self.assertTrue(any("unexpected emitted seq" in reason for reason in result["reasons"]))

    def test_duplicate_tool_record_fails(self) -> None:
        validity = make_validity(self.case, RUN_ID)
        validity["tool_events"].append(validity["tool_events"][0])
        result = self.evaluate(validity)
        self.assertFalse(result["passed"])
        self.assertEqual(result["duplicates"], [f"valid-{RUN_ID}-1"])

    def test_misattributed_record_fails(self) -> None:
        validity = make_validity(self.case, RUN_ID)
        validity["tool_events"].append(
            falco_line(f"valid-{RUN_ID}-7", BASE_NS, rule="Some Other Rule")
        )
        result = self.evaluate(validity)
        self.assertFalse(result["passed"])
        self.assertEqual(result["misattributed"], [f"valid-{RUN_ID}-7"])

    def test_unexpected_nonce_fails(self) -> None:
        validity = make_validity(self.case, RUN_ID)
        validity["tool_events"].append(
            falco_line(f"valid-{RUN_ID}-{PARITY_PROBE_COUNT + 1}", BASE_NS)
        )
        result = self.evaluate(validity)
        self.assertFalse(result["passed"])
        self.assertEqual(
            result["unexpected_nonces"], [f"valid-{RUN_ID}-{PARITY_PROBE_COUNT + 1}"]
        )

    def test_parse_error_fails(self) -> None:
        validity = make_validity(self.case, RUN_ID)
        validity["tool_events"].append(falco_line("valid-x-1", "not-a-timestamp"))
        result = self.evaluate(validity)
        self.assertFalse(result["passed"])
        self.assertEqual(result["parse_errors"], 1)
        self.assertTrue(any("could not be parsed" in reason for reason in result["reasons"]))

    def test_non_emitted_and_incomplete_emissions_rejected(self) -> None:
        validity = make_validity(self.case, RUN_ID)
        validity["emitted"][0]["status"] = "failed"
        validity["emitted"][1]["emit_before_ns"] = None
        result = self.evaluate(validity)
        self.assertFalse(result["passed"])
        reasons = [entry["reason"] for entry in result["rejected_emissions"]]
        self.assertIn("status is 'failed'", reasons)
        self.assertIn("emit_before_ns is missing", reasons)
        self.assertEqual(result["emitted"], PARITY_PROBE_COUNT - 2)

    def test_tool_health_and_identity_checks(self) -> None:
        validity = make_validity(self.case, RUN_ID)
        validity["tool"] = "tetragon"
        validity["tool_healthy"] = False
        validity["tool_errors"] = ["falco pod restarted"]
        result = self.evaluate(validity)
        self.assertFalse(result["passed"])
        self.assertTrue(any("case runtime" in reason for reason in result["reasons"]))
        self.assertTrue(any("not healthy" in reason for reason in result["reasons"]))
        self.assertTrue(any("falco pod restarted" in reason for reason in result["reasons"]))

        validity = make_validity(self.case, RUN_ID)
        validity["tool_healthy"] = None
        result = self.evaluate(validity)
        self.assertFalse(result["passed"])
        self.assertTrue(any("health was not recorded" in reason for reason in result["reasons"]))

    def test_non_runtime_case_fails(self) -> None:
        result = evaluate_parity(
            self.design, "base", {"tool": "none", "emitted": [], "tool_events": []}, run_id=RUN_ID
        )
        self.assertFalse(result["passed"])
        self.assertTrue(any("runtime case" in reason for reason in result["reasons"]))


class SessionTests(ParityTestBase):
    def make_config(self) -> Any:
        return build_parity_config(self.design, case_id="falco", data_root=self.data)

    def run_session(self, backend: Any) -> dict[str, Any]:
        return run_parity_session(
            self.design, self.make_config(), backend, clock=lambda: 1_790_500_000_000_000_000
        )

    def test_session_passes_and_archives(self) -> None:
        backend = FakeBackend(self.design)
        report = self.run_session(backend)
        self.assertTrue(report["passed"], report["failure_reasons"])
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["probe_count"], PARITY_PROBE_COUNT)
        self.assertEqual(report["interval_s"], PARITY_INTERVAL_S)
        self.assertTrue(report["evaluation"]["passed"])

        session_dir = Path(report["session_dir"])
        self.assertEqual(session_dir.parent, self.data / "raw" / "parity")
        self.assertTrue(session_dir.name.startswith("parity-falco-"))
        for relative in (
            "snapshot/cluster-state.json",
            "snapshot/cluster-state-post.json",
            "validity/validity.json",
            "validity/generator.jsonl",
            "validity/tool-events.jsonl",
            "parity.json",
        ):
            self.assertTrue((session_dir / relative).is_file(), relative)
        on_disk = json.loads((session_dir / "parity.json").read_text(encoding="utf-8"))
        self.assertEqual(on_disk, report)
        generator_lines = (session_dir / "validity" / "generator.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(generator_lines), PARITY_PROBE_COUNT)
        event_lines = (session_dir / "validity" / "tool-events.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(event_lines), PARITY_PROBE_COUNT)

        self.assertIn(
            ("run_validity_probes", "falco", report["session_id"], 100, 1.0), backend.calls
        )
        call_names = [call[0] for call in backend.calls]
        self.assertEqual(call_names.count("reconcile_case"), 1)
        self.assertEqual(call_names.count("collect_snapshot"), 1)
        self.assertEqual(call_names.count("run_connectivity_probes"), 1)
        self.assertEqual(call_names.count("observe_cluster_state"), 1)
        self.assertEqual(call_names.count("run_window"), 0)  # no HTTP load during parity
        self.assertTrue(report["gates"]["pre"]["G1"]["passed"])
        self.assertTrue(report["gates"]["post"]["G1"]["passed"])
        self.assertTrue(report["gates"]["post"]["G6"]["passed"])

    def test_session_pre_gate_failure_skips_validity(self) -> None:
        backend = FakeBackend(self.design)
        backend.fail_probe_cases["falco"] = 1
        report = self.run_session(backend)
        self.assertFalse(report["passed"])
        self.assertIsNone(report["evaluation"])
        self.assertFalse(report["gates"]["pre"]["G2"]["passed"])
        self.assertNotIn("run_validity_probes", [call[0] for call in backend.calls])
        self.assertTrue((Path(report["session_dir"]) / "parity.json").is_file())

    def test_session_parity_mismatch_fails(self) -> None:
        backend = FakeBackend(self.design)
        backend.fail_validity_cases["falco"] = 1
        report = self.run_session(backend)
        self.assertFalse(report["passed"])
        self.assertFalse(report["evaluation"]["passed"])
        self.assertTrue(report["evaluation"]["missing_nonces"])
        self.assertTrue(
            any(reason.startswith("parity:") for reason in report["failure_reasons"]),
            report["failure_reasons"],
        )

    def test_session_records_backend_error(self) -> None:
        class BrokenValidityBackend(FakeBackend):
            def run_validity_probes(self, case_id: str, **kwargs: Any) -> dict[str, Any]:
                self.calls.append(("run_validity_probes", case_id, kwargs))
                raise BackendError("generator unreachable")

        report = self.run_session(BrokenValidityBackend(self.design))
        self.assertFalse(report["passed"])
        self.assertTrue(
            any("backend error: generator unreachable" in reason for reason in report["failure_reasons"]),
            report["failure_reasons"],
        )
        self.assertTrue((Path(report["session_dir"]) / "parity.json").is_file())


if __name__ == "__main__":
    unittest.main()
