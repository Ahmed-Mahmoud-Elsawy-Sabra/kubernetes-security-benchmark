"""Tests for bench.calibration (QPS ladder) and its session artifacts.

No Kubernetes cluster is needed: the session runs against the in-memory
``FakeBackend`` from ``tests/test_runner.py``.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any, Mapping

from bench.calibration import (
    MIN_LADDER_LEVELS,
    CalibrationError,
    build_calibration_config,
    level_criteria,
    parse_ladder,
    round_half_up,
    run_calibration_session,
    static_criteria,
)
from bench.layout import calibration_session_dir, write_jsonl
from bench.matrix import load_design
from bench.runner import RUN_VALID

try:  # ``unittest discover -s tests`` puts tests/ on sys.path
    from test_runner import FakeBackend
except ImportError:  # pragma: no cover - direct ``python -m unittest tests.test_calibration``
    from tests.test_runner import FakeBackend

LADDER = (10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0)


class CalibrationTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.design = load_design()

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.data = self.root / "data"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def make_config(self, **overrides: Any) -> Any:
        kwargs: dict[str, Any] = {
            "topology": "inter",
            "connections": 8,
            "ladder": LADDER,
            "data_root": self.data,
        }
        kwargs.update(overrides)
        return build_calibration_config(self.design, **kwargs)

    def context(self, **overrides: Any) -> dict[str, Any]:
        context: dict[str, Any] = {
            "fortio": {"error_pct": 0.5, "p95_ms": 8.0},
            "fortio_error": None,
            "headroom": {
                "fortio_cpu_cores": 0.3,
                "fortio_cpu_limit_cores": 1.0,
                "fortio_throttled_periods": 0,
            },
            "metrics": {"node_cpu_pct_worker1": 25.0},
            "supporting_metrics": {},
            "events_emitted": 1200,
            "rate": 10.0,
            "gates": {},
            "status": RUN_VALID,
        }
        context.update(overrides)
        return context


class ConfigTests(CalibrationTestBase):
    def test_matrix_defaults_are_resolved(self) -> None:
        config = self.make_config()
        self.assertEqual(config.kind, "calibration")
        self.assertEqual(config.matrix_id, "v2-2x3")
        self.assertEqual(config.case_id, "base")
        self.assertEqual(config.topology, "inter")
        self.assertEqual(config.topology_name, "inter-node")
        self.assertEqual(config.target_url, "http://web-w2.tenant-a.svc.cluster.local/")
        self.assertEqual(config.event_rate_target, 10.0)
        self.assertAlmostEqual(config.factor, 0.60)
        self.assertEqual(config.round_to_rps, 10.0)
        self.assertEqual(config.error_rate_pct_lt, 1.0)
        self.assertEqual(config.saturation_knee_p95_ratio_max, 1.25)
        self.assertEqual(config.replicate_windows, 3)
        self.assertEqual(config.replicate_p95_cv_pct_max, 5.0)
        self.assertEqual(config.worker1_cpu_pct_max, 80.0)
        self.assertEqual(config.thresholds.fortio_cpu_limit_pct_max, 60.0)
        self.assertEqual(config.thresholds.fortio_throttled_periods_max, 0)
        self.assertEqual(config.windows.warmup_seconds, 60.0)
        self.assertEqual(config.windows.measurement_seconds, 120.0)
        self.assertEqual(config.windows.quiescence_seconds, 60.0)
        self.assertEqual(config.windows.quiescence_max_wait_seconds, 180.0)

        payload = config.to_dict()
        self.assertEqual(payload["kind"], "calibration")
        self.assertEqual(payload["ladder"], list(LADDER))
        self.assertEqual(payload["topology_name"], "inter-node")
        self.assertNotIn("data_root", payload)
        self.assertEqual(payload["windows"]["measurement_seconds"], 120.0)

    def test_intra_topology_uses_worker_one_target(self) -> None:
        config = self.make_config(topology="intra")
        self.assertEqual(config.topology_name, "intra-node")
        self.assertEqual(config.target_url, "http://web-w1.tenant-a.svc.cluster.local/")
        self.assertEqual(config.window_id, "intra")

    def test_invalid_topology_and_connections(self) -> None:
        with self.assertRaises(CalibrationError):
            self.make_config(topology="primary")
        for value in (0, -1, 1.5, "x", None, True):
            with self.subTest(connections=value):
                with self.assertRaises(CalibrationError):
                    self.make_config(connections=value)
        self.assertEqual(self.make_config(connections="12").connections, 12)

    def test_calibrated_case_must_be_baseline(self) -> None:
        for case_id in ("falco", "np", "nope"):
            with self.subTest(calibrated_case=case_id):
                raw = dict(self.design.raw)
                calibration = dict(raw["qps_calibration"])
                calibration["calibrated_case"] = case_id
                raw["qps_calibration"] = calibration
                design = replace(self.design, raw=raw)
                with self.assertRaises(CalibrationError):
                    build_calibration_config(
                        design,
                        topology="inter",
                        connections=8,
                        ladder=LADDER,
                        data_root=self.data,
                    )

    def test_parse_ladder_accepts_minimum_and_rejects_bad_levels(self) -> None:
        minimum = ",".join(str(10 * index) for index in range(1, MIN_LADDER_LEVELS + 1))
        self.assertEqual(len(parse_ladder(minimum)), MIN_LADDER_LEVELS)
        self.assertEqual(parse_ladder("10, 12.5, 20, 30, 40, 50, 60, 70"), (10.0, 12.5, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0))
        for text in (
            "",
            "10,20,30",
            "10,20,30,40,50,60,70",
            "10,20,30,40,50,60,70,70",
            "80,70,60,50,40,30,20,10",
            "0,10,20,30,40,50,60,70",
            "-10,10,20,30,40,50,60,70",
            "nan,10,20,30,40,50,60,70",
            "inf,10,20,30,40,50,60,70",
            "10,20,x,40,50,60,70,80",
            "10,,20,30,40,50,60,70",
        ):
            with self.subTest(ladder=text):
                with self.assertRaises(CalibrationError):
                    parse_ladder(text)

    def test_round_half_up(self) -> None:
        self.assertEqual(round_half_up(63.0, 10), 60.0)
        self.assertEqual(round_half_up(65.0, 10), 70.0)
        self.assertEqual(round_half_up(64.9, 10), 60.0)
        self.assertEqual(round_half_up(48.0, 10), 50.0)
        self.assertEqual(round_half_up(0.4, 1), 0.0)
        self.assertEqual(round_half_up(2.5, 1), 3.0)
        with self.assertRaises(CalibrationError):
            round_half_up(10.0, 0)


class CriteriaTests(CalibrationTestBase):
    def test_static_criteria_boundaries(self) -> None:
        config = self.make_config()
        criteria = static_criteria(config)(self.context())
        self.assertTrue(all(entry["passed"] for entry in criteria.values()), criteria)

        # Strictly below for the error rate: exactly 1% fails.
        failing = static_criteria(config)(self.context(fortio={"error_pct": 1.0, "p95_ms": 8.0}))
        self.assertFalse(failing["error_rate_pct"]["passed"])
        passing = static_criteria(config)(self.context(fortio={"error_pct": 0.999, "p95_ms": 8.0}))
        self.assertTrue(passing["error_rate_pct"]["passed"])

        # Inclusive maxima for the resources: exactly at the limit passes.
        at_limit = static_criteria(config)(
            self.context(
                headroom={
                    "fortio_cpu_cores": 0.6,
                    "fortio_cpu_limit_cores": 1.0,
                    "fortio_throttled_periods": 0,
                },
                metrics={"node_cpu_pct_worker1": 80.0},
            )
        )
        self.assertTrue(at_limit["fortio_cpu_limit_pct"]["passed"])
        self.assertTrue(at_limit["worker1_cpu_pct"]["passed"])
        self.assertEqual(at_limit["fortio_cpu_limit_pct"]["value"], 60.0)

        over = static_criteria(config)(
            self.context(
                headroom={
                    "fortio_cpu_cores": 0.601,
                    "fortio_cpu_limit_cores": 1.0,
                    "fortio_throttled_periods": 1,
                },
                metrics={"node_cpu_pct_worker1": 80.1},
            )
        )
        self.assertFalse(over["fortio_cpu_limit_pct"]["passed"])
        self.assertFalse(over["fortio_throttled_periods"]["passed"])
        self.assertFalse(over["worker1_cpu_pct"]["passed"])

    def test_static_criteria_fail_closed_on_missing_evidence(self) -> None:
        config = self.make_config()
        criteria = static_criteria(config)(
            self.context(
                fortio=None,
                headroom={"fortio_cpu_cores": 0.3, "fortio_cpu_limit_cores": 0.0, "fortio_throttled_periods": None},
                metrics={},
            )
        )
        self.assertFalse(criteria["error_rate_pct"]["passed"])
        self.assertFalse(criteria["fortio_cpu_limit_pct"]["passed"])
        self.assertIsNone(criteria["fortio_cpu_limit_pct"]["value"])
        self.assertFalse(criteria["fortio_throttled_periods"]["passed"])
        self.assertFalse(criteria["worker1_cpu_pct"]["passed"])

    def test_saturation_knee(self) -> None:
        config = self.make_config()
        evaluate = level_criteria(config, 8.0)
        at_limit = evaluate(self.context(fortio={"error_pct": 0.0, "p95_ms": 10.0}))
        self.assertTrue(at_limit["saturation_knee_p95"]["passed"])
        self.assertEqual(at_limit["saturation_knee_p95"]["max"], 10.0)
        above = evaluate(self.context(fortio={"error_pct": 0.0, "p95_ms": 10.01}))
        self.assertFalse(above["saturation_knee_p95"]["passed"])

        first = level_criteria(config, None)(self.context(fortio={"error_pct": 0.0, "p95_ms": 50.0}))
        self.assertTrue(first["saturation_knee_p95"]["exempt"])
        self.assertTrue(first["saturation_knee_p95"]["passed"])
        missing = level_criteria(config, None)(self.context(fortio=None))
        self.assertFalse(missing["saturation_knee_p95"]["passed"])


class SessionTests(CalibrationTestBase):
    def run_session(self, backend: Any, config: Any = None) -> dict[str, Any]:
        return run_calibration_session(
            self.design,
            config or self.make_config(),
            backend,
            clock=lambda: 1_790_500_000_000_000_000,
        )

    def test_session_passes_and_archives_ladder_replicates(self) -> None:
        backend = FakeBackend(self.design)
        report = self.run_session(backend)
        self.assertTrue(report["passed"], report["failure_reasons"])
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["qps_max"], 80.0)
        self.assertEqual(report["qps"], 50.0)
        self.assertEqual(report["replicate_p95_cv_pct"], 0.0)
        self.assertTrue(report["ladder_exhausted"])
        self.assertEqual(len(report["levels"]), 8)
        self.assertEqual(len(report["replicates"]), 3)

        session_dir = Path(report["session_dir"])
        self.assertEqual(session_dir.parent, self.data / "raw" / "calibration")
        self.assertTrue(session_dir.name.startswith("cal-inter-"))
        self.assertTrue(session_dir.name.islower())
        self.assertTrue((session_dir / "snapshot" / "cluster-state.json").is_file())
        on_disk = json.loads((session_dir / "calibration.json").read_text(encoding="utf-8"))
        self.assertEqual(on_disk, report)
        fragment = json.loads((session_dir / "manifest-fragment.json").read_text(encoding="utf-8"))
        self.assertEqual(fragment["matrix_id"], "v2-2x3")
        self.assertEqual(fragment["loads"], {"QPS_inter": 50.0, "C_inter": 8})
        self.assertEqual(fragment["calibration"]["qps_max_rps"], 80.0)

        for index, level in enumerate(LADDER, start=1):
            level_dir = session_dir / "ladder" / f"level-{index:02d}"
            for name in ("window.json", "metrics.json", "fortio.json", "generator.jsonl"):
                self.assertTrue((level_dir / name).is_file(), f"{level_dir / name}")
            document = json.loads((level_dir / "window.json").read_text(encoding="utf-8"))
            self.assertEqual(document["phase"], "calibration")
            self.assertEqual(document["window_id"], "inter")
            self.assertEqual(document["qps_target"], level)
            self.assertEqual(document["status"], RUN_VALID)
            self.assertIn("criteria", document)
            self.assertTrue(document["criteria"]["saturation_knee_p95"]["passed"])
        for index in range(1, 4):
            replicate = session_dir / "replicates" / f"replicate-{index:02d}"
            self.assertTrue((replicate / "window.json").is_file())
            document = json.loads((replicate / "window.json").read_text(encoding="utf-8"))
            self.assertNotIn("saturation_knee_p95", document["criteria"])

        specs = backend.window_specs
        self.assertEqual(len(specs), 11)
        self.assertEqual(specs[0].run_id, f"{report['session_id']}-level-01")
        self.assertEqual(specs[8].run_id, f"{report['session_id']}-replicate-01")
        for spec in specs:
            self.assertEqual(spec.block_id, report["session_id"])
            self.assertEqual(spec.case_id, "base")
            self.assertEqual(spec.window_id, "inter")
            self.assertEqual(spec.topology, "inter-node")
            self.assertEqual(spec.target_url, "http://web-w2.tenant-a.svc.cluster.local/")
            self.assertEqual(spec.connections, 8)
            self.assertEqual(spec.event_rate_target, 10.0)
            self.assertEqual(spec.phase, "calibration")
            self.assertEqual(spec.order_in_run, 1)
        self.assertEqual([spec.qps_target for spec in specs[:8]], list(LADDER))
        self.assertEqual({spec.qps_target for spec in specs[8:]}, {80.0})

        call_names = [call[0] for call in backend.calls]
        self.assertEqual(call_names.count("reconcile_case"), 1)
        self.assertEqual(call_names.count("collect_snapshot"), 1)
        self.assertEqual(call_names.count("run_connectivity_probes"), 1)
        self.assertEqual(call_names.count("run_window"), 11)
        self.assertEqual(call_names.count("wait_quiescence"), 10)
        self.assertEqual(
            report["quiescence"][0]["between"], ["ladder/level-01", "ladder/level-02"]
        )

    def test_session_stops_at_first_failing_level(self) -> None:
        class ThirdLevelFailsBackend(FakeBackend):
            def run_window(self, spec: Any, window_path: Path) -> dict[str, Any]:
                evidence = super().run_window(spec, window_path)
                if spec.run_id.endswith("-level-03"):
                    evidence["fortio_document"]["ActualQPS"] = 1.0
                return evidence

        report = self.run_session(ThirdLevelFailsBackend(self.design))
        self.assertFalse(report["passed"])
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["qps_max"], 20.0)
        self.assertIsNone(report["qps"])
        self.assertEqual(len(report["levels"]), 3)
        self.assertFalse(report["levels"][-1]["passed"])
        self.assertIn("G5", report["levels"][-1]["failed_gates"])
        self.assertEqual(report["replicates"], [])
        self.assertTrue(
            any("ladder/level-03" in reason for reason in report["failure_reasons"]),
            report["failure_reasons"],
        )
        self.assertFalse((Path(report["session_dir"]) / "manifest-fragment.json").exists())

    def test_session_pre_gate_failure_runs_no_windows(self) -> None:
        backend = FakeBackend(self.design)
        backend.fail_probe_cases["base"] = 1
        report = self.run_session(backend)
        self.assertFalse(report["passed"])
        self.assertEqual(report["levels"], [])
        self.assertEqual(backend.window_specs, [])
        self.assertFalse(report["gates"]["pre"]["G2"]["passed"])
        self.assertTrue(
            any(reason.startswith("G2:") for reason in report["failure_reasons"]),
            report["failure_reasons"],
        )
        self.assertTrue((Path(report["session_dir"]) / "calibration.json").is_file())

    def test_session_records_backend_error_as_failed_report(self) -> None:
        backend = FakeBackend(self.design)
        backend.raise_on_window = 1
        report = self.run_session(backend)
        self.assertFalse(report["passed"])
        self.assertEqual(report["levels"], [])
        self.assertTrue(
            any("backend error" in reason for reason in report["failure_reasons"]),
            report["failure_reasons"],
        )
        session_dir = Path(report["session_dir"])
        self.assertTrue((session_dir / "calibration.json").is_file())
        self.assertFalse((session_dir / "manifest-fragment.json").exists())

    def test_session_fails_when_quiescence_does_not_stabilize(self) -> None:
        class UnstableBackend(FakeBackend):
            def wait_quiescence(self, *, quiescence_seconds: float, max_wait_seconds: float) -> dict[str, Any]:
                super().wait_quiescence(
                    quiescence_seconds=quiescence_seconds, max_wait_seconds=max_wait_seconds
                )
                return {"stabilized": False, "reason": "cpu still elevated"}

        report = self.run_session(UnstableBackend(self.design))
        self.assertFalse(report["passed"])
        self.assertEqual(len(report["levels"]), 1)
        self.assertTrue(
            any("quiescence: cpu still elevated" in reason for reason in report["failure_reasons"]),
            report["failure_reasons"],
        )

    def test_session_fails_when_replicate_cv_exceeds_limit(self) -> None:
        class VaryingReplicateBackend(FakeBackend):
            def __init__(self, design: Any) -> None:
                super().__init__(design)
                self.replicate_index = 0

            def run_window(self, spec: Any, window_path: Path) -> dict[str, Any]:
                evidence = super().run_window(spec, window_path)
                if "replicate" in spec.run_id:
                    values = (8.0, 10.0, 12.0)
                    seconds = values[self.replicate_index % len(values)] / 1000.0
                    self.replicate_index += 1
                    evidence["fortio_document"]["DurationHistogram"]["Percentiles"][1][
                        "Value"
                    ] = seconds
                return evidence

        report = self.run_session(VaryingReplicateBackend(self.design))
        self.assertFalse(report["passed"])
        self.assertEqual(report["qps_max"], 80.0)
        self.assertIsNone(report["qps"])
        self.assertAlmostEqual(report["replicate_p95_cv_pct"], 20.0)
        self.assertTrue(
            any("replicate p95 CV" in reason for reason in report["failure_reasons"]),
            report["failure_reasons"],
        )

    def test_session_fails_when_worker_cpu_criterion_fails(self) -> None:
        class HotWorkerBackend(FakeBackend):
            def run_window(self, spec: Any, window_path: Path) -> dict[str, Any]:
                evidence = super().run_window(spec, window_path)
                evidence["metrics"]["node_cpu_pct_worker1"] = 85.0
                return evidence

        report = self.run_session(HotWorkerBackend(self.design))
        self.assertFalse(report["passed"])
        self.assertEqual(len(report["levels"]), 1)
        level = report["levels"][0]
        self.assertFalse(level["passed"])
        self.assertFalse(level["criteria"]["worker1_cpu_pct"]["passed"])
        self.assertIn("criteria", level["failed_gates"])


class LayoutTests(CalibrationTestBase):
    def test_session_dir_collision_suffix(self) -> None:
        stamp = "20261222t101530z"
        first = calibration_session_dir(self.data, "inter", stamp=stamp)
        second = calibration_session_dir(self.data, "inter", stamp=stamp)
        third = calibration_session_dir(self.data, "inter", stamp=stamp)
        self.assertEqual(first.name, f"cal-inter-{stamp}")
        self.assertEqual(second.name, f"cal-inter-{stamp}-02")
        self.assertEqual(third.name, f"cal-inter-{stamp}-03")
        self.assertTrue(first.is_dir() and second.is_dir() and third.is_dir())
        with self.assertRaises(ValueError):
            calibration_session_dir(self.data, "primary")

    def test_write_jsonl_is_lf_and_append_only(self) -> None:
        path = self.data / "raw" / "records.jsonl"
        write_jsonl(path, [{"a": 1}, "raw line\n"])
        self.assertEqual(path.read_text(encoding="utf-8"), '{"a": 1}\nraw line\n')
        self.assertNotIn(b"\r", path.read_bytes())
        with self.assertRaises(FileExistsError):
            write_jsonl(path, ["again"])
        write_jsonl(path, ["replaced"], overwrite=True)
        self.assertEqual(path.read_text(encoding="utf-8"), "replaced\n")


if __name__ == "__main__":
    unittest.main()
