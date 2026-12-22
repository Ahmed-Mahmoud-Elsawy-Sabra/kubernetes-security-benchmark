"""Tests for bench.cli, the module entry point, and the official wrapper.

No test in this file needs a Kubernetes cluster: execution subcommands and
the calibration/parity sessions are exercised through the patched
``make_backend``/``make_runner`` factories and an in-memory ``FakeBackend``.
"""

from __future__ import annotations

import contextlib
import csv
import io
import json
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import mock

import yaml

from bench import __version__
from bench.cli import EXIT_FAILED, EXIT_NOT_AVAILABLE, EXIT_OK, EXIT_USAGE, main
from bench.cluster import BackendUnavailable
from bench.design import (
    WINDOW_INTER_FIRST,
    WINDOW_INTRA_FIRST,
    assign_window_orders,
    plan_main_block,
    plan_sweep_block,
)
from bench.export import EVENTS_COLUMNS, WINDOWS_COLUMNS
from bench.layout import write_json
from bench.matrix import DEFAULT_MATRIX_PATH, REPO_ROOT, load_design
from bench.runner import BackendError, Runner
from bench.settings import RETRY_BACKOFF_SECONDS, WindowSettings

try:  # ``unittest discover -s tests`` puts tests/ on sys.path
    from test_runner import FakeBackend
except ImportError:  # pragma: no cover - direct ``python -m unittest tests.test_cli``
    from tests.test_runner import FakeBackend

PILOT_LOADS = {"QPS_inter": 60, "QPS_intra": 40, "C_inter": 8, "C_intra": 4}

# Short windows keep the in-memory block executions instantaneous while still
# exercising every gate (G5 requires positive load and at least one sweep event).
FAST_WINDOWS = WindowSettings(
    warmup_seconds=0.5,
    measurement_seconds=0.5,
    quiescence_seconds=0.5,
    quiescence_max_wait_seconds=1.0,
    cooldown_seconds=0.0,
    sweep_warmup_seconds=0.5,
    sweep_min_events=1,
)


def load_args(loads: dict[str, Any] | None = None) -> tuple[str, ...]:
    values = dict(PILOT_LOADS if loads is None else loads)
    return (
        "--qps-inter", str(values["QPS_inter"]),
        "--qps-intra", str(values["QPS_intra"]),
        "--c-inter", str(values["C_inter"]),
        "--c-intra", str(values["C_intra"]),
    )

MINIMAL_COLUMNS = [
    "run_id",
    "block_id",
    "block_index",
    "case_id",
    "topology",
    "window_id",
    "gate_status",
    "latency_p95_ms",
]


def run_cli(*argv: str) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(list(argv))
    return code, stdout.getvalue(), stderr.getvalue()


def minimal_windows_rows(n_blocks: int = 4) -> list[dict[str, str]]:
    design = load_design()
    rows: list[dict[str, str]] = []
    for b in range(1, n_blocks + 1):
        level = 10.0 + 0.5 * b
        cells = {
            "base": level,
            "np": 1.10 * level,
            "falco": 1.05 * level,
            "tetragon": 1.02 * level,
            "np-falco": 1.10 * 1.05 * 1.2 * level,
            "np-tetragon": 1.10 * 1.02 * 1.01 * level,
        }
        for index, case in enumerate(design.cases, start=1):
            for topology, window_id, scale in (
                ("inter-node", "inter", 1.0),
                ("intra-node", "intra", 0.6),
            ):
                rows.append(
                    {
                        "run_id": f"b{b:03d}-r{index:02d}-{case.id}",
                        "block_id": f"block-{b:03d}",
                        "block_index": str(b),
                        "case_id": case.id,
                        "topology": topology,
                        "window_id": window_id,
                        "gate_status": "valid",
                        "latency_p95_ms": f"{cells[case.id] * scale:.6f}",
                    }
                )
    return rows


def write_windows_csv(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=MINIMAL_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column, "") for column in MINIMAL_COLUMNS})


class ValidateCommandTests(unittest.TestCase):
    def test_validate_prints_matrix_summary(self) -> None:
        code, out, err = run_cli("validate")
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["matrix_id"], "v2-2x3")
        self.assertEqual(
            payload["cases"], ["base", "np", "falco", "tetragon", "np-falco", "np-tetragon"]
        )
        self.assertEqual(payload["baseline_case"], "base")
        self.assertEqual(payload["interactions"], ["I_falco", "I_tetragon"])
        self.assertEqual(len(payload["secondary_contrasts"]), 7)
        self.assertEqual(payload["sweep_cases"], ["np-falco", "np-tetragon"])
        self.assertEqual(payload["sweep_rates_exec_per_s"], [10, 50, 100, 250, 500, 1000])

    def test_validate_rejects_broken_matrix(self) -> None:
        raw = yaml.safe_load(DEFAULT_MATRIX_PATH.read_text(encoding="utf-8"))
        raw["cases"] = [case for case in raw["cases"] if case["id"] != "falco"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "matrix.yaml"
            path.write_text(yaml.safe_dump(raw), encoding="utf-8")
            code, out, err = run_cli("--matrix", str(path), "validate")
        self.assertEqual(code, EXIT_USAGE)
        self.assertEqual(out, "")
        self.assertIn("error:", err)

    def test_validate_missing_matrix_file(self) -> None:
        code, out, err = run_cli("--matrix", "does-not-exist.yaml", "validate")
        self.assertEqual(code, EXIT_USAGE)
        self.assertEqual(out, "")
        self.assertIn("error:", err)


class PlanBlockCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.design = load_design()

    def test_pilot_plan_is_complete_and_deterministic(self) -> None:
        args = (
            "plan-block",
            "--index",
            "1",
            "--kind",
            "pilot",
            "--blocks",
            "4",
            "--master-seed",
            "test",
            "--git-commit",
            "deadbeef",
        )
        code, out, err = run_cli(*args)
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(err, "")
        plan = json.loads(out)
        self.assertEqual(plan["block_id"], "block-001")
        self.assertEqual(plan["block_index"], 1)
        self.assertEqual(plan["kind"], "pilot")
        self.assertEqual(plan["matrix_id"], "v2-2x3")
        self.assertEqual(plan["git_commit"], "deadbeef")
        self.assertEqual(plan["orchestrator_version"], __version__)
        self.assertEqual(plan["master_seed"], "test")
        self.assertIn(plan["window_order"], (WINDOW_INTER_FIRST, WINDOW_INTRA_FIRST))
        self.assertEqual(sorted(plan["case_order"]), sorted(self.design.case_ids))
        self.assertEqual([run["case_id"] for run in plan["runs"]], plan["case_order"])
        self.assertEqual([run["run_index"] for run in plan["runs"]], [1, 2, 3, 4, 5, 6])
        for run in plan["runs"]:
            self.assertEqual(run["run_id"], f"b001-r{run['run_index']:02d}-{run['case_id']}")
            self.assertEqual(run["run_dir"], f"run-{run['run_index']:02d}-{run['case_id']}")
            self.assertNotIn("rate_exec_per_s", run)

        code_again, out_again, _ = run_cli(*args)
        self.assertEqual(code_again, EXIT_OK)
        self.assertEqual(out_again, out)

    def test_case_order_ignores_window_order(self) -> None:
        code_a, out_a, _ = run_cli(
            "plan-block", "--index", "2", "--kind", "pilot", "--blocks", "4",
            "--master-seed", "seed-x", "--git-commit", "c",
        )
        code_b, out_b, _ = run_cli(
            "plan-block", "--index", "2", "--kind", "pilot",
            "--window-order", WINDOW_INTRA_FIRST,
            "--master-seed", "seed-x", "--git-commit", "c",
        )
        self.assertEqual((code_a, code_b), (EXIT_OK, EXIT_OK))
        plan_a, plan_b = json.loads(out_a), json.loads(out_b)
        self.assertEqual(plan_a["case_order"], plan_b["case_order"])
        self.assertEqual(plan_b["window_order"], WINDOW_INTRA_FIRST)

    def test_confirmatory_batch_is_balanced(self) -> None:
        orders: list[str] = []
        for index in range(1, 7):
            code, out, err = run_cli(
                "plan-block", "--index", str(index), "--kind", "confirmatory",
                "--blocks", "6", "--master-seed", "conf-seed", "--git-commit", "abc",
            )
            self.assertEqual(code, EXIT_OK, err)
            plan = json.loads(out)
            self.assertEqual(plan["kind"], "confirmatory")
            self.assertEqual(plan["block_index"], index)
            self.assertEqual(plan["block_id"], f"block-{index:03d}")
            self.assertEqual(sorted(plan["case_order"]), sorted(self.design.case_ids))
            self.assertEqual(len(plan["runs"]), 6)
            orders.append(plan["window_order"])
        self.assertEqual(
            Counter(orders), Counter({WINDOW_INTER_FIRST: 3, WINDOW_INTRA_FIRST: 3})
        )

    def test_confirmatory_with_odd_blocks_is_rejected(self) -> None:
        code, out, err = run_cli(
            "plan-block", "--index", "1", "--kind", "confirmatory",
            "--blocks", "5", "--master-seed", "s",
        )
        self.assertEqual(code, EXIT_USAGE)
        self.assertEqual(out, "")
        self.assertIn("even", err)

    def test_sweep_plan(self) -> None:
        code, out, err = run_cli(
            "plan-block", "--index", "2", "--kind", "sweep",
            "--master-seed", "sw", "--git-commit", "c",
        )
        self.assertEqual(code, EXIT_OK, err)
        plan = json.loads(out)
        self.assertEqual(plan["kind"], "sweep")
        self.assertEqual(plan["block_id"], "block-002")
        self.assertEqual(plan["window_order"], "inter-only")
        self.assertEqual(len(plan["runs"]), 12)
        combos = {(run["case_id"], run["rate_exec_per_s"]) for run in plan["runs"]}
        self.assertEqual(
            combos, {(case, rate) for case in self.design.sweep_cases for rate in self.design.sweep_rates}
        )
        expected = plan_sweep_block(
            self.design,
            block_index=2,
            master_seed="sw",
            orchestrator_version=__version__,
            git_commit="c",
        )
        self.assertEqual(plan, expected)

    def test_master_seed_required_without_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch("bench.cli.REPO_ROOT", Path(tmp)):
                code, out, err = run_cli(
                    "--repo-root", tmp, "plan-block", "--index", "1",
                    "--kind", "pilot", "--blocks", "4",
                )
                self.assertEqual(code, EXIT_USAGE)
                self.assertEqual(out, "")
                self.assertIn("--master-seed", err)

                manifest = Path(tmp) / "data" / "metadata" / "experiment-manifest.json"
                write_json(manifest, {"master_seed": "manifest-seed"})
                code, out, err = run_cli(
                    "--repo-root", tmp, "plan-block", "--index", "1",
                    "--kind", "pilot", "--blocks", "4", "--git-commit", "c",
                )
                self.assertEqual(code, EXIT_OK, err)
                plan = json.loads(out)
                self.assertEqual(plan["master_seed"], "manifest-seed")
                self.assertEqual(plan["git_commit"], "c")

    def test_out_file_and_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "block.json"
            args = (
                "plan-block", "--index", "1", "--kind", "pilot",
                "--window-order", WINDOW_INTER_FIRST, "--master-seed", "s",
                "--git-commit", "c", "--out", str(out_path),
            )
            code, out, err = run_cli(*args)
            self.assertEqual(code, EXIT_OK)
            self.assertIn("plan written", err)
            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8")), json.loads(out))

            code, out, err = run_cli(*args)
            self.assertEqual(code, EXIT_USAGE)
            self.assertEqual(out, "")
            self.assertIn("--force", err)

            code, out, err = run_cli(*args, "--force")
            self.assertEqual(code, EXIT_OK)
            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8")), json.loads(out))

    def test_plan_block_usage_errors(self) -> None:
        code, out, err = run_cli("plan-block", "--index", "1", "--master-seed", "s")
        self.assertEqual((code, out), (EXIT_USAGE, ""))
        self.assertIn("--blocks", err)

        code, out, err = run_cli(
            "plan-block", "--index", "5", "--blocks", "4", "--master-seed", "s"
        )
        self.assertEqual((code, out), (EXIT_USAGE, ""))
        self.assertIn("outside", err)

        code, out, err = run_cli(
            "plan-block", "--index", "0", "--window-order", WINDOW_INTER_FIRST,
            "--master-seed", "s",
        )
        self.assertEqual((code, out), (EXIT_USAGE, ""))


class StatusCommandTests(unittest.TestCase):
    def test_empty_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run_cli("--repo-root", tmp, "status", "--json")
            self.assertEqual(code, EXIT_OK, err)
            payload = json.loads(out)
            self.assertEqual(payload["blocks"], [])
            self.assertEqual(payload["data_root"], str(Path(tmp) / "data"))
            self.assertEqual(set(payload["summary"].values()), {0})

            code, out, err = run_cli("--repo-root", tmp, "status")
            self.assertEqual(code, EXIT_OK, err)
            self.assertIn("no blocks found", out)

    def test_status_summarizes_pending_and_finished_runs(self) -> None:
        design = load_design()
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            block_path = data / "raw" / "blocks" / "block-001"
            plan = plan_main_block(
                design,
                block_index=1,
                master_seed="s",
                window_order=WINDOW_INTER_FIRST,
                kind="pilot",
                orchestrator_version=__version__,
                git_commit="abc",
            )
            write_json(block_path / "block.json", plan)
            records = [
                {"status": "valid", "failed_gates": []},
                {"status": "invalid", "failed_gates": ["G5"]},
                {"status": "failed", "failed_gates": ["G2"]},
            ]
            for planned, record in zip(plan["runs"][:3], records):
                write_json(block_path / planned["run_dir"] / "run.json", record)

            sweep_path = data / "raw" / "sweep" / "block-001"
            sweep_plan = plan_sweep_block(
                design,
                block_index=1,
                master_seed="s",
                orchestrator_version=__version__,
                git_commit="abc",
            )
            write_json(sweep_path / "block.json", sweep_plan)

            code, out, err = run_cli("--repo-root", tmp, "status", "--json")
            self.assertEqual(code, EXIT_OK, err)
            payload = json.loads(out)
            self.assertEqual(len(payload["blocks"]), 2)
            self.assertEqual(payload["blocks"][0]["family"], "main")
            self.assertEqual(payload["blocks"][1]["family"], "sweep")
            self.assertEqual(payload["blocks"][0]["block_id"], "block-001")
            self.assertEqual(payload["blocks"][1]["block_id"], "block-001")
            self.assertEqual(
                payload["summary"],
                {
                    "blocks": 2,
                    "runs_total": 18,
                    "runs_valid": 1,
                    "runs_invalid": 1,
                    "runs_failed": 1,
                    "runs_pending": 15,
                },
            )
            main_runs = payload["blocks"][0]["runs"]
            self.assertEqual([run["status"] for run in main_runs[:4]], ["valid", "invalid", "failed", "pending"])
            self.assertEqual(main_runs[1]["failed_gates"], ["G5"])
            self.assertEqual(main_runs[2]["failed_gates"], ["G2"])

            code, out, err = run_cli("--repo-root", tmp, "status")
            self.assertEqual(code, EXIT_OK, err)
            self.assertIn("[main] block-001", out)
            self.assertIn("[sweep] block-001", out)
            self.assertIn("failed=G5", out)
            self.assertIn("failed=G2", out)
            self.assertIn("valid=1 invalid=1 failed=1 pending=15", out)


class ExecutionTestBase(unittest.TestCase):
    """Patches the CLI factories with an in-memory backend and fast runner."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.design = load_design()

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.data = self.root / "data"
        self.backend = FakeBackend(self.design)
        self.make_backend_calls: list[tuple[Any, Any, Path]] = []
        self.make_runner_calls: list[tuple[Any, ...]] = []
        self.sleeps: list[float] = []
        self.now_ns = 1_790_500_000_000_000_000
        self.backend_factory_error: Exception | None = None

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def fake_make_backend(self, design: Any, settings: Any, *, repo_root: Path) -> Any:
        self.make_backend_calls.append((design, settings, repo_root))
        if self.backend_factory_error is not None:
            raise self.backend_factory_error
        return self.backend

    def fake_make_runner(
        self,
        design: Any,
        settings: Any,
        backend: Any,
        data_root_path: Path,
        *,
        git_commit: str = "",
    ) -> Runner:
        self.make_runner_calls.append((design, settings, backend, data_root_path, git_commit))
        fast_settings = replace(settings, windows=FAST_WINDOWS)
        return Runner(
            design,
            fast_settings,
            backend,
            data_root_path,
            orchestrator_version="test-orch",
            git_commit=git_commit,
            clock=lambda: self.now_ns,
            sleep=self.sleeps.append,
        )

    def run_exec(self, *argv: str) -> tuple[int, str, str]:
        with (
            mock.patch("bench.cli.make_backend", self.fake_make_backend),
            mock.patch("bench.cli.make_runner", self.fake_make_runner),
            mock.patch("bench.cli._git_commit", lambda: "deadbeef"),
        ):
            return run_cli("--repo-root", str(self.root), *argv)

    def write_manifest(self, payload: dict[str, Any]) -> Path:
        path = self.data / "metadata" / "experiment-manifest.json"
        write_json(path, payload, overwrite=True)
        return path

    def write_frozen_manifest(self, **overrides: Any) -> Path:
        payload: dict[str, Any] = {
            "matrix_id": "v2-2x3",
            "master_seed": "frozen-seed",
            "loads": {
                "QPS_inter": 75,
                "QPS_intra": 55,
                "C_inter": 10,
                "C_intra": 5,
                "r_ref_exec_per_s": 12,
            },
            "preregistration": {"version": "v1", "frozen": True},
        }
        payload.update(overrides)
        return self.write_manifest(payload)

    def read_block_plan(self, index: int, *, sweep: bool = False) -> dict[str, Any]:
        family = "sweep" if sweep else "blocks"
        path = self.data / "raw" / family / f"block-{index:03d}" / "block.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def read_json(self, path: Path) -> Any:
        return json.loads(path.read_text(encoding="utf-8"))


class RunBlockPilotTests(ExecutionTestBase):
    def test_pilot_block_derives_order_and_uses_cli_overrides(self) -> None:
        code, out, err = self.run_exec(
            "run-block", "--index", "2", "--blocks", "3", "--master-seed", "cli-seed",
            "--qps-inter", "61", "--qps-intra", "41", "--c-inter", "9", "--c-intra", "5",
        )
        self.assertEqual(code, EXIT_OK, err)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["command"], "run-block")
        self.assertEqual(payload["kind"], "pilot")
        self.assertEqual(payload["data_root"], str(self.data))
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(payload["preflight"], {"cluster": True})
        self.assertEqual(len(payload["blocks"]), 1)
        block = payload["blocks"][0]
        self.assertEqual(block["block_id"], "block-002")
        self.assertEqual(block["status"], "completed")
        self.assertEqual(len(block["runs"]), 6)
        self.assertTrue(all(run["status"] == "valid" for run in block["runs"]))

        expected_order = assign_window_orders(
            range(1, 4), kind="pilot", master_seed="cli-seed"
        )[2]
        plan = self.read_block_plan(2)
        self.assertEqual(plan["kind"], "pilot")
        self.assertEqual(plan["block_index"], 2)
        self.assertEqual(plan["master_seed"], "cli-seed")
        self.assertEqual(plan["window_order"], expected_order)
        self.assertEqual(plan["git_commit"], "deadbeef")
        self.assertEqual(sorted(plan["case_order"]), sorted(self.design.case_ids))

        design_arg, settings, repo_root = self.make_backend_calls[0]
        self.assertEqual(design_arg.matrix_id, "v2-2x3")
        self.assertEqual(repo_root, self.root)
        self.assertEqual(settings.kind, "pilot")
        self.assertEqual(settings.master_seed, "cli-seed")
        self.assertFalse(settings.prereg_frozen)
        self.assertIsNone(settings.manifest_path)
        self.assertEqual(
            settings.loads.to_dict(),
            {
                "QPS_inter": 61.0,
                "QPS_intra": 41.0,
                "C_inter": 9,
                "C_intra": 5,
                "r_ref_exec_per_s": 10.0,
            },
        )
        self.assertIs(self.make_runner_calls[0][2], self.backend)
        self.assertEqual(self.make_runner_calls[0][3], self.data)
        self.assertEqual(self.make_runner_calls[0][4], "deadbeef")

        self.assertEqual(self.backend.calls[0], ("preflight",))
        self.assertEqual(self.backend.calls[-1], ("close",))
        specs = self.backend.window_specs
        self.assertEqual(
            {(spec.window_id, spec.qps_target, spec.connections) for spec in specs},
            {("inter", 61.0, 9), ("intra", 41.0, 5)},
        )
        self.assertEqual({spec.event_rate_target for spec in specs}, {10.0})
        self.assertEqual({spec.warmup_seconds for spec in specs}, {0.5})

    def test_pilot_block_explicit_window_order(self) -> None:
        code, out, err = self.run_exec(
            "run-block", "--index", "1", "--window-order", WINDOW_INTRA_FIRST,
            "--master-seed", "s", *load_args(),
        )
        self.assertEqual(code, EXIT_OK, err)
        self.assertEqual(json.loads(out)["status"], "completed")
        plan = self.read_block_plan(1)
        self.assertEqual(plan["window_order"], WINDOW_INTRA_FIRST)
        self.assertEqual(self.backend.window_specs[0].window_id, "intra")
        self.assertEqual(self.backend.window_specs[0].order_in_run, 1)

    def test_pilot_block_seed_from_manifest(self) -> None:
        self.write_manifest({"master_seed": "manifest-seed"})
        code, out, err = self.run_exec(
            "run-block", "--index", "1", "--window-order", WINDOW_INTER_FIRST,
            *load_args(),
        )
        self.assertEqual(code, EXIT_OK, err)
        plan = self.read_block_plan(1)
        self.assertEqual(plan["master_seed"], "manifest-seed")
        self.assertEqual(self.make_backend_calls[0][1].master_seed, "manifest-seed")

    def test_pilot_block_usage_and_configuration_errors(self) -> None:
        cases = [
            (
                ("run-block", "--index", "1", "--master-seed", "s", *load_args()),
                "--blocks",
            ),
            (
                ("run-block", "--index", "4", "--blocks", "3", "--master-seed", "s", *load_args()),
                "outside",
            ),
            (("run-block", "--index", "0", "--master-seed", "s", *load_args()), "index"),
            (
                ("run-block", "--index", "1", "--window-order", WINDOW_INTER_FIRST, *load_args()),
                "master seed",
            ),
            (
                ("run-block", "--index", "1", "--window-order", WINDOW_INTER_FIRST,
                 "--master-seed", "s"),
                "missing calibrated loads",
            ),
            (
                ("run-block", "--index", "1", "--window-order", WINDOW_INTER_FIRST,
                 "--master-seed", "s", "--qps-inter", "0", "--qps-intra", "40",
                 "--c-inter", "8", "--c-intra", "4"),
                "QPS_inter",
            ),
            (
                ("run-block", "--index", "1", "--window-order", WINDOW_INTER_FIRST,
                 "--master-seed", "s", "--qps-inter", "60", "--qps-intra", "40",
                 "--c-inter", "2.5", "--c-intra", "4"),
                "C_inter",
            ),
        ]
        for argv, needle in cases:
            with self.subTest(argv=argv):
                code, out, err = self.run_exec(*argv)
                self.assertEqual(code, EXIT_USAGE)
                self.assertEqual(out, "")
                self.assertIn(needle, err)
        self.assertEqual(self.make_backend_calls, [])
        self.assertFalse(self.data.exists())


class ConfirmatoryTests(ExecutionTestBase):
    def test_run_block_confirmatory_uses_fresh_frozen_manifest(self) -> None:
        self.write_frozen_manifest()
        code, out, err = self.run_exec(
            "run-block", "--index", "2", "--kind", "confirmatory", "--blocks", "4"
        )
        self.assertEqual(code, EXIT_OK, err)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["command"], "run-block")
        self.assertEqual(payload["kind"], "confirmatory")
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(len(payload["blocks"]), 1)
        block = payload["blocks"][0]
        self.assertEqual(block["block_id"], "block-002")
        self.assertEqual(block["status"], "completed")
        self.assertTrue(all(run["status"] == "valid" for run in block["runs"]))

        _, settings, repo_root = self.make_backend_calls[0]
        self.assertEqual(repo_root, self.root)
        self.assertEqual(settings.kind, "confirmatory")
        self.assertEqual(settings.master_seed, "frozen-seed")
        self.assertTrue(settings.prereg_frozen)
        self.assertEqual(settings.manifest_path, self.data / "metadata" / "experiment-manifest.json")
        self.assertEqual(
            settings.loads.to_dict(),
            {
                "QPS_inter": 75.0,
                "QPS_intra": 55.0,
                "C_inter": 10,
                "C_intra": 5,
                "r_ref_exec_per_s": 12.0,
            },
        )
        expected_order = assign_window_orders(
            range(1, 5), kind="confirmatory", master_seed="frozen-seed"
        )[2]
        plan = self.read_block_plan(2)
        self.assertEqual(plan["kind"], "confirmatory")
        self.assertEqual(plan["block_index"], 2)
        self.assertEqual(plan["master_seed"], "frozen-seed")
        self.assertEqual(plan["window_order"], expected_order)
        specs = self.backend.window_specs
        self.assertEqual(
            {(spec.window_id, spec.qps_target, spec.connections) for spec in specs},
            {("inter", 75.0, 10), ("intra", 55.0, 5)},
        )
        self.assertEqual({spec.event_rate_target for spec in specs}, {12.0})
        self.assertEqual(self.backend.calls[0], ("preflight",))
        self.assertEqual(self.backend.calls[-1], ("close",))

    def test_run_confirmatory_two_blocks(self) -> None:
        self.write_frozen_manifest()
        code, out, err = self.run_exec("run-confirmatory", "--blocks", "2")
        self.assertEqual(code, EXIT_OK, err)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["command"], "run-confirmatory")
        self.assertEqual(payload["kind"], "confirmatory")
        self.assertEqual(payload["status"], "completed")
        self.assertEqual([b["block_id"] for b in payload["blocks"]], ["block-001", "block-002"])
        self.assertTrue(
            all(run["status"] == "valid" for b in payload["blocks"] for run in b["runs"])
        )
        expected = assign_window_orders(range(1, 3), kind="confirmatory", master_seed="frozen-seed")
        orders = []
        for index in (1, 2):
            plan = self.read_block_plan(index)
            self.assertEqual(plan["kind"], "confirmatory")
            self.assertEqual(plan["master_seed"], "frozen-seed")
            self.assertEqual(plan["window_order"], expected[index])
            orders.append(plan["window_order"])
        self.assertEqual(
            Counter(orders), Counter({WINDOW_INTER_FIRST: 1, WINDOW_INTRA_FIRST: 1})
        )
        self.assertEqual(self.backend.calls[-1], ("close",))

    def test_run_confirmatory_four_blocks(self) -> None:
        self.write_frozen_manifest()
        code, out, err = self.run_exec("run-confirmatory", "--blocks", "4")
        self.assertEqual(code, EXIT_OK, err)
        payload = json.loads(out)
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(
            [b["block_id"] for b in payload["blocks"]],
            ["block-001", "block-002", "block-003", "block-004"],
        )
        expected = assign_window_orders(range(1, 5), kind="confirmatory", master_seed="frozen-seed")
        orders = []
        for index in range(1, 5):
            plan = self.read_block_plan(index)
            self.assertEqual(plan["window_order"], expected[index])
            orders.append(plan["window_order"])
        self.assertEqual(
            Counter(orders), Counter({WINDOW_INTER_FIRST: 2, WINDOW_INTRA_FIRST: 2})
        )
        self.assertTrue(
            all(run["status"] == "valid" for b in payload["blocks"] for run in b["runs"])
        )

    def test_confirmatory_cli_option_rejections(self) -> None:
        cases = [
            (
                ("run-block", "--index", "1", "--kind", "confirmatory", "--blocks", "2",
                 "--window-order", WINDOW_INTER_FIRST),
                "--window-order",
            ),
            (
                ("run-block", "--index", "1", "--kind", "confirmatory", "--blocks", "2",
                 "--master-seed", "other"),
                "--master-seed",
            ),
            (
                ("run-block", "--index", "1", "--kind", "confirmatory", "--blocks", "2",
                 "--qps-inter", "60"),
                "CLI load overrides",
            ),
            (
                ("run-block", "--index", "1", "--kind", "confirmatory", "--blocks", "2",
                 "--qps-intra", "40"),
                "CLI load overrides",
            ),
            (
                ("run-block", "--index", "1", "--kind", "confirmatory", "--blocks", "2",
                 "--c-inter", "8"),
                "CLI load overrides",
            ),
            (
                ("run-block", "--index", "1", "--kind", "confirmatory", "--blocks", "2",
                 "--c-intra", "4"),
                "CLI load overrides",
            ),
            (
                ("run-block", "--index", "1", "--kind", "confirmatory", "--blocks", "2",
                 "--r-ref", "10"),
                "CLI load overrides",
            ),
            (("run-confirmatory", "--blocks", "2", "--window-order", WINDOW_INTER_FIRST), "--window-order"),
            (("run-confirmatory", "--blocks", "2", "--master-seed", "other"), "--master-seed"),
            (("run-confirmatory", "--blocks", "2", "--qps-inter", "60"), "CLI load overrides"),
            (("run-confirmatory", "--blocks", "2", "--r-ref", "10"), "CLI load overrides"),
        ]
        for argv, needle in cases:
            with self.subTest(argv=argv):
                code, out, err = self.run_exec(*argv)
                self.assertEqual(code, EXIT_USAGE)
                self.assertEqual(out, "")
                self.assertIn(needle, err)
        self.assertEqual(self.make_backend_calls, [])
        self.assertFalse(self.data.exists())

    def test_confirmatory_batch_size_rejections(self) -> None:
        cases = [
            (("run-block", "--index", "1", "--kind", "confirmatory"), "even --blocks"),
            (("run-block", "--index", "1", "--kind", "confirmatory", "--blocks", "3"), "even"),
            (("run-block", "--index", "1", "--kind", "confirmatory", "--blocks", "0"), "even"),
            (
                ("run-block", "--index", "3", "--kind", "confirmatory", "--blocks", "2"),
                "outside",
            ),
            (("run-confirmatory", "--blocks", "3"), "even"),
            (("run-confirmatory", "--blocks", "0"), "even"),
        ]
        for argv, needle in cases:
            with self.subTest(argv=argv):
                code, out, err = self.run_exec(*argv)
                self.assertEqual(code, EXIT_USAGE)
                self.assertEqual(out, "")
                self.assertIn(needle, err)
        self.assertEqual(self.make_backend_calls, [])
        self.assertFalse(self.data.exists())

    def test_confirmatory_requires_frozen_manifest_and_loads(self) -> None:
        # No manifest at all: the frozen master seed is missing first.
        code, out, err = self.run_exec("run-confirmatory", "--blocks", "2")
        self.assertEqual((code, out), (EXIT_USAGE, ""))
        self.assertIn("master_seed", err)
        self.assertIn("experiment-manifest.json", err)

        code, out, err = self.run_exec(
            "run-block", "--index", "1", "--kind", "confirmatory", "--blocks", "2"
        )
        self.assertEqual((code, out), (EXIT_USAGE, ""))
        self.assertIn("master_seed", err)

        # Manifest exists but the freeze marker is absent or wrong.
        for preregistration in (
            {"version": "v1", "frozen": False},
            {"version": "v0", "frozen": True},
            {"version": "v1"},
            {},
        ):
            with self.subTest(preregistration=preregistration):
                self.write_frozen_manifest(preregistration=preregistration)
                code, out, err = self.run_exec("run-confirmatory", "--blocks", "2")
                self.assertEqual((code, out), (EXIT_USAGE, ""))
                self.assertIn("pre-registration v1", err)

        self.write_frozen_manifest(preregistration={})
        code, out, err = self.run_exec(
            "run-block", "--index", "1", "--kind", "confirmatory", "--blocks", "2"
        )
        self.assertEqual((code, out), (EXIT_USAGE, ""))
        self.assertIn("pre-registration v1", err)

        # Frozen, but the master seed or loads are missing.
        self.write_frozen_manifest(master_seed=None)
        code, out, err = self.run_exec("run-confirmatory", "--blocks", "2")
        self.assertEqual((code, out), (EXIT_USAGE, ""))
        self.assertIn("master_seed", err)

        self.write_frozen_manifest(
            loads={"QPS_inter": 75, "QPS_intra": 55, "C_inter": 10}
        )
        code, out, err = self.run_exec("run-confirmatory", "--blocks", "2")
        self.assertEqual((code, out), (EXIT_USAGE, ""))
        self.assertIn("requires frozen loads", err)
        self.assertIn("C_intra", err)

        payload = {
            "matrix_id": "v2-2x3",
            "master_seed": "frozen-seed",
            "preregistration": {"version": "v1", "frozen": True},
        }
        self.write_manifest(payload)
        code, out, err = self.run_exec("run-confirmatory", "--blocks", "2")
        self.assertEqual((code, out), (EXIT_USAGE, ""))
        self.assertIn("QPS_inter", err)

        # A matrix mismatch is also a configuration error.
        self.write_frozen_manifest(matrix_id="v1-legacy")
        code, out, err = self.run_exec("run-confirmatory", "--blocks", "2")
        self.assertEqual((code, out), (EXIT_USAGE, ""))
        self.assertIn("matrix_id", err)

        self.assertEqual(self.make_backend_calls, [])
        self.assertFalse((self.data / "raw").exists())


class RunPilotTests(ExecutionTestBase):
    def test_run_pilot_defaults_to_three_blocks(self) -> None:
        code, out, err = self.run_exec("run-pilot", "--master-seed", "pilot-seed", *load_args())
        self.assertEqual(code, EXIT_OK, err)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["command"], "run-pilot")
        self.assertEqual(payload["kind"], "pilot")
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(
            [b["block_id"] for b in payload["blocks"]],
            ["block-001", "block-002", "block-003"],
        )
        self.assertTrue(
            all(run["status"] == "valid" for b in payload["blocks"] for run in b["runs"])
        )
        expected = assign_window_orders(range(1, 4), kind="pilot", master_seed="pilot-seed")
        for index in (1, 2, 3):
            plan = self.read_block_plan(index)
            self.assertEqual(plan["kind"], "pilot")
            self.assertEqual(plan["master_seed"], "pilot-seed")
            self.assertEqual(plan["window_order"], expected[index])
        settings = self.make_runner_calls[0][1]
        self.assertEqual(settings.kind, "pilot")
        self.assertEqual(
            settings.loads.to_dict(),
            {
                "QPS_inter": 60.0,
                "QPS_intra": 40.0,
                "C_inter": 8,
                "C_intra": 4,
                "r_ref_exec_per_s": 10.0,
            },
        )
        self.assertEqual(self.backend.calls[0], ("preflight",))
        self.assertEqual(self.backend.calls[-1], ("close",))

    def test_run_pilot_four_blocks(self) -> None:
        code, out, err = self.run_exec(
            "run-pilot", "--blocks", "4", "--master-seed", "p4", *load_args()
        )
        self.assertEqual(code, EXIT_OK, err)
        payload = json.loads(out)
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(len(payload["blocks"]), 4)
        expected = assign_window_orders(range(1, 5), kind="pilot", master_seed="p4")
        for index in range(1, 5):
            plan = self.read_block_plan(index)
            self.assertEqual(plan["window_order"], expected[index])
            self.assertEqual(plan["master_seed"], "p4")

    def test_run_pilot_batch_size_validation(self) -> None:
        for blocks in ("2", "6", "0", "-1"):
            with self.subTest(blocks=blocks):
                code, out, err = self.run_exec(
                    "run-pilot", "--blocks", blocks, "--master-seed", "s", *load_args()
                )
                self.assertEqual(code, EXIT_USAGE)
                self.assertEqual(out, "")
                self.assertIn("between 3 and 5", err)
        self.assertEqual(self.make_backend_calls, [])
        self.assertFalse(self.data.exists())

    def test_run_pilot_requires_seed_and_loads(self) -> None:
        code, out, err = self.run_exec("run-pilot", *load_args())
        self.assertEqual((code, out), (EXIT_USAGE, ""))
        self.assertIn("master seed", err)

        code, out, err = self.run_exec("run-pilot", "--master-seed", "s")
        self.assertEqual((code, out), (EXIT_USAGE, ""))
        self.assertIn("missing calibrated loads", err)
        self.assertEqual(self.make_backend_calls, [])

    def test_pilot_batch_stops_after_first_failed_block(self) -> None:
        for case_id in self.design.case_ids:
            self.backend.fail_windows[(case_id, "inter")] = 3
        code, out, err = self.run_exec(
            "run-pilot", "--master-seed", "batch-fail", *load_args()
        )
        self.assertEqual(code, EXIT_FAILED)
        payload = json.loads(out)
        self.assertEqual(payload["command"], "run-pilot")
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(len(payload["blocks"]), 1)
        block = payload["blocks"][0]
        self.assertEqual(block["block_id"], "block-001")
        self.assertEqual(block["status"], "failed")
        first = block["runs"][0]
        self.assertEqual(first["status"], "invalid")
        self.assertEqual(first["attempts_used"], 3)
        self.assertEqual(first["failed_gates"], ["G5"])
        self.assertTrue(all(run["status"] == "pending" for run in block["runs"][1:]))
        self.assertFalse((self.data / "raw" / "blocks" / "block-002").exists())
        self.assertFalse((self.data / "raw" / "blocks" / "block-003").exists())
        plan = self.read_block_plan(1)
        run_dir = self.data / "raw" / "blocks" / "block-001" / plan["runs"][0]["run_dir"]
        record = self.read_json(run_dir / "run.json")
        self.assertEqual(record["status"], "invalid")
        self.assertEqual(record["attempts_used"], 3)
        self.assertEqual(len(record["attempts"]), 3)
        self.assertNotIn("archived_to", record["attempts"][2])
        for attempt in (1, 2):
            archive = run_dir / "attempts" / f"attempt-{attempt:02d}" / "run.json"
            self.assertTrue(archive.is_file(), archive)
        self.assertEqual(self.sleeps, [RETRY_BACKOFF_SECONDS, RETRY_BACKOFF_SECONDS])
        self.assertEqual(self.backend.calls[-1], ("close",))


class RunSweepBlockTests(ExecutionTestBase):
    def test_sweep_block_executes_all_twelve_combinations(self) -> None:
        code, out, err = self.run_exec(
            "run-sweep-block", "--index", "1", "--master-seed", "sweep-seed",
            "--qps-inter", "60", "--c-inter", "8",
        )
        self.assertEqual(code, EXIT_OK, err)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["command"], "run-sweep-block")
        self.assertEqual(payload["kind"], "sweep")
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(len(payload["blocks"]), 1)
        block = payload["blocks"][0]
        self.assertEqual(block["block_id"], "block-001")
        self.assertEqual(block["family"], "sweep")
        self.assertEqual(block["status"], "completed")
        self.assertEqual(len(block["runs"]), 12)
        self.assertTrue(all(run["status"] == "valid" for run in block["runs"]))

        plan = self.read_block_plan(1, sweep=True)
        self.assertEqual(plan["kind"], "sweep")
        self.assertEqual(plan["window_order"], "inter-only")
        self.assertEqual(plan["master_seed"], "sweep-seed")
        self.assertEqual(
            {(run["case_id"], run["rate_exec_per_s"]) for run in plan["runs"]},
            {
                (case_id, rate)
                for case_id in self.design.sweep_cases
                for rate in self.design.sweep_rates
            },
        )
        _, settings, _ = self.make_backend_calls[0]
        self.assertEqual(settings.kind, "sweep")
        self.assertEqual(
            settings.loads.to_dict(),
            {
                "QPS_inter": 60.0,
                "QPS_intra": 0.0,
                "C_inter": 8,
                "C_intra": 1,
                "r_ref_exec_per_s": 10.0,
            },
        )
        specs = self.backend.window_specs
        self.assertEqual(len(specs), 12)
        self.assertTrue(
            all(
                spec.phase == "sweep"
                and spec.window_id == "inter"
                and spec.topology == "inter-node"
                and spec.order_in_run == 1
                for spec in specs
            )
        )
        self.assertTrue(
            all(spec.qps_target == 60.0 and spec.connections == 8 for spec in specs)
        )
        self.assertEqual(
            sorted({spec.event_rate_target for spec in specs}),
            [float(rate) for rate in sorted(self.design.sweep_rates)],
        )
        # sweep_min_events=1 in FAST_WINDOWS: T(r) = max(0.5, ceil(1/r)) = 1 s.
        self.assertEqual({spec.measurement_seconds for spec in specs}, {1.0})
        self.assertEqual({spec.warmup_seconds for spec in specs}, {0.5})
        self.assertEqual(self.backend.calls[0], ("preflight",))
        self.assertEqual(self.backend.calls[-1], ("close",))

    def test_sweep_block_requires_inter_loads_and_valid_index(self) -> None:
        code, out, err = self.run_exec(
            "run-sweep-block", "--index", "1", "--master-seed", "s"
        )
        self.assertEqual((code, out), (EXIT_USAGE, ""))
        self.assertIn("missing calibrated loads", err)
        self.assertIn("QPS_inter", err)

        for index in ("0", "-1"):
            with self.subTest(index=index):
                code, out, err = self.run_exec(
                    "run-sweep-block", "--index", index, "--master-seed", "s",
                    "--qps-inter", "60", "--c-inter", "8",
                )
                self.assertEqual((code, out), (EXIT_USAGE, ""))
                self.assertIn("index", err)
        self.assertEqual(self.make_backend_calls, [])
        self.assertFalse(self.data.exists())


class PreflightAndFailureTests(ExecutionTestBase):
    PILOT_BLOCK_ARGS = (
        "run-block", "--index", "1", "--window-order", WINDOW_INTER_FIRST,
        "--master-seed", "s",
    )

    def test_factory_unavailable_exits_3_without_touching_data(self) -> None:
        self.backend_factory_error = BackendUnavailable("cluster unreachable")
        code, out, err = self.run_exec(*self.PILOT_BLOCK_ARGS, *load_args())
        self.assertEqual(code, EXIT_NOT_AVAILABLE)
        self.assertEqual(out, "")
        self.assertIn("cluster unreachable", err)
        self.assertIn("no experiment was executed", err)
        self.assertFalse(self.data.exists())
        self.assertEqual(self.make_runner_calls, [])

    def test_factory_backend_error_and_oserror_exit_1(self) -> None:
        for error, needle in (
            (BackendError("backend init failed"), "backend init failed"),
            (OSError("cannot open kubeconfig"), "cannot open kubeconfig"),
        ):
            with self.subTest(error=type(error).__name__):
                self.make_backend_calls.clear()
                self.backend_factory_error = error
                code, out, err = self.run_exec(*self.PILOT_BLOCK_ARGS, *load_args())
                self.assertEqual(code, EXIT_FAILED)
                self.assertEqual(out, "")
                self.assertIn(needle, err)
                self.assertFalse(self.data.exists())
                self.assertEqual(self.make_runner_calls, [])

    def test_preflight_unavailable_exits_3_and_closes_backend(self) -> None:
        def unavailable() -> dict[str, Any]:
            raise BackendUnavailable("kubectl cannot reach the API server")

        self.backend.preflight = unavailable  # type: ignore[method-assign]
        code, out, err = self.run_exec(*self.PILOT_BLOCK_ARGS, *load_args())
        self.assertEqual(code, EXIT_NOT_AVAILABLE)
        self.assertEqual(out, "")
        self.assertIn("no experiment was executed", err)
        self.assertFalse(self.data.exists())
        self.assertEqual(self.backend.calls, [("close",)])
        self.assertEqual(self.make_runner_calls, [])

    def test_preflight_errors_exit_1_and_close_backend(self) -> None:
        for error, needle in (
            (BackendError("prometheus is down"), "prometheus is down"),
            (OSError("ssh binary missing"), "ssh binary missing"),
        ):
            with self.subTest(error=type(error).__name__):
                self.backend = FakeBackend(self.design)

                def failing_preflight(err: Exception = error) -> dict[str, Any]:
                    raise err

                self.backend.preflight = failing_preflight  # type: ignore[method-assign]
                code, out, err = self.run_exec(*self.PILOT_BLOCK_ARGS, *load_args())
                self.assertEqual(code, EXIT_FAILED)
                self.assertEqual(out, "")
                self.assertIn("preflight failed", err)
                self.assertIn(needle, err)
                self.assertFalse(self.data.exists())
                self.assertEqual(self.backend.calls, [("close",)])
                self.assertEqual(self.make_runner_calls, [])

    def test_orchestrator_error_exits_1_with_failed_summary(self) -> None:
        self.backend.orchestrator_error_on_window = 1
        code, out, err = self.run_exec(*self.PILOT_BLOCK_ARGS, *load_args())
        self.assertEqual(code, EXIT_FAILED)
        payload = json.loads(out)
        self.assertEqual(payload["command"], "run-block")
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["blocks"], [])
        self.assertIn("simulated orchestrator bug", err)
        self.assertEqual(self.backend.calls[-1], ("close",))
        plan = self.read_block_plan(1)
        run_dir = self.data / "raw" / "blocks" / "block-001" / plan["runs"][0]["run_dir"]
        record = self.read_json(run_dir / "run.json")
        self.assertEqual(record["status"], "failed")
        self.assertEqual(record["failure_class"], "orchestrator")
        self.assertIn("RuntimeError", record["failure_reasons"][0])

    def test_persistent_gate_failure_exits_1_and_archives_attempts(self) -> None:
        for case_id in self.design.case_ids:
            self.backend.fail_windows[(case_id, "inter")] = 3
        code, out, err = self.run_exec(*self.PILOT_BLOCK_ARGS, *load_args())
        self.assertEqual(code, EXIT_FAILED)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(len(payload["blocks"]), 1)
        block = payload["blocks"][0]
        self.assertEqual(block["status"], "failed")
        self.assertEqual(block["runs"][0]["status"], "invalid")
        self.assertEqual(block["runs"][0]["attempts_used"], 3)
        self.assertEqual(block["runs"][0]["failed_gates"], ["G5"])
        self.assertTrue(all(run["status"] == "pending" for run in block["runs"][1:]))
        plan = self.read_block_plan(1)
        run_dir = self.data / "raw" / "blocks" / "block-001" / plan["runs"][0]["run_dir"]
        record = self.read_json(run_dir / "run.json")
        self.assertEqual(record["status"], "invalid")
        self.assertEqual(record["attempts_used"], 3)
        self.assertEqual(len(record["attempts"]), 3)
        self.assertEqual(record["attempts"][0]["archived_to"], "attempts/attempt-01")
        self.assertEqual(record["attempts"][1]["archived_to"], "attempts/attempt-02")
        self.assertNotIn("archived_to", record["attempts"][2])
        for attempt in (1, 2):
            archive = run_dir / "attempts" / f"attempt-{attempt:02d}" / "run.json"
            self.assertTrue(archive.is_file(), archive)
        self.assertFalse((run_dir / "attempts" / "attempt-03").exists())
        self.assertEqual(self.sleeps, [RETRY_BACKOFF_SECONDS, RETRY_BACKOFF_SECONDS])
        self.assertEqual(self.backend.calls[-1], ("close",))


class CalibrationCommandTests(ExecutionTestBase):
    LADDER = "10,20,30,40,50,60,70,80"

    def calibration_args(self, *extra: str) -> tuple[str, ...]:
        return (
            "calibrate-qps",
            "--topology",
            "inter",
            "--connections",
            "8",
            "--ladder",
            self.LADDER,
            *extra,
        )

    def test_calibration_session_completes(self) -> None:
        code, out, err = self.run_exec(*self.calibration_args())
        self.assertEqual(code, EXIT_OK, err)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["command"], "calibrate-qps")
        self.assertEqual(payload["kind"], "calibration")
        self.assertEqual(payload["data_root"], str(self.data))
        self.assertEqual(payload["status"], "completed")
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["topology"], "inter")
        self.assertEqual(payload["case_id"], "base")
        self.assertEqual(payload["preflight"], {"cluster": True})
        report = payload["report"]
        self.assertEqual(report["session_id"], payload["session_id"])
        self.assertEqual(report["session_dir"], payload["session_dir"])
        self.assertEqual(report["qps_max"], 80.0)
        self.assertEqual(report["qps"], 50.0)
        self.assertTrue((Path(payload["session_dir"]) / "calibration.json").is_file())
        self.assertTrue((Path(payload["session_dir"]) / "manifest-fragment.json").is_file())

        _, config, repo_root = self.make_backend_calls[0]
        self.assertEqual(repo_root, self.root)
        self.assertEqual(config.kind, "calibration")
        self.assertEqual(config.topology, "inter")
        self.assertEqual(config.connections, 8)
        self.assertEqual(config.ladder, (10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0))
        self.assertEqual(self.backend.calls[-1], ("close",))

    def test_calibration_gate_failure_exits_1_without_stderr(self) -> None:
        self.backend.fail_probe_cases["base"] = 1
        code, out, err = self.run_exec(*self.calibration_args())
        self.assertEqual(code, EXIT_FAILED)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["status"], "failed")
        self.assertFalse(payload["passed"])
        self.assertEqual(payload["report"]["levels"], [])
        self.assertEqual(self.backend.calls[-1], ("close",))

    def test_calibration_backend_error_recorded(self) -> None:
        self.backend.raise_on_window = 1
        code, out, err = self.run_exec(*self.calibration_args())
        self.assertEqual(code, EXIT_FAILED)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["status"], "failed")
        self.assertTrue(
            any("backend error" in reason for reason in payload["report"]["failure_reasons"])
        )

    def test_calibration_preflight_unavailable_exits_3(self) -> None:
        def unavailable() -> dict[str, Any]:
            raise BackendUnavailable("kubectl cannot reach the API server")

        self.backend.preflight = unavailable  # type: ignore[method-assign]
        code, out, err = self.run_exec(*self.calibration_args())
        self.assertEqual(code, EXIT_NOT_AVAILABLE)
        self.assertEqual(out, "")
        self.assertIn("no experiment was executed", err)
        self.assertFalse(self.data.exists())
        self.assertEqual(self.backend.calls, [("close",)])

    def test_calibration_preflight_error_exits_1(self) -> None:
        def failing() -> dict[str, Any]:
            raise BackendError("prometheus is down")

        self.backend.preflight = failing  # type: ignore[method-assign]
        code, out, err = self.run_exec(*self.calibration_args())
        self.assertEqual(code, EXIT_FAILED)
        self.assertEqual(out, "")
        self.assertIn("preflight failed", err)
        self.assertIn("prometheus is down", err)
        self.assertFalse(self.data.exists())

    def test_calibration_argument_validation(self) -> None:
        for argv in (
            ("calibrate-qps", "--connections", "8", "--ladder", self.LADDER),
            ("calibrate-qps", "--topology", "inter", "--ladder", self.LADDER),
            ("calibrate-qps", "--topology", "inter", "--connections", "8"),
            ("calibrate-qps", "--topology", "primary", "--connections", "8", "--ladder", self.LADDER),
        ):
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit):
                    run_cli("--repo-root", str(self.root), *argv)

        for connections, ladder in (("0", self.LADDER), ("8", "10,20,30")):
            with self.subTest(connections=connections, ladder=ladder):
                code, out, err = self.run_exec(
                    "calibrate-qps", "--topology", "inter",
                    "--connections", connections, "--ladder", ladder,
                )
                self.assertEqual((code, out), (EXIT_USAGE, ""))
                self.assertNotEqual(err, "")
        self.assertEqual(self.make_backend_calls, [])
        self.assertFalse(self.data.exists())


class ParityCommandTests(ExecutionTestBase):
    def test_parity_session_completes(self) -> None:
        code, out, err = self.run_exec("parity-test", "--case", "falco")
        self.assertEqual(code, EXIT_OK, err)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["command"], "parity-test")
        self.assertEqual(payload["kind"], "parity")
        self.assertEqual(payload["data_root"], str(self.data))
        self.assertEqual(payload["status"], "completed")
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["case_id"], "falco")
        report = payload["report"]
        self.assertEqual(report["probe_count"], 100)
        self.assertEqual(report["evaluation"]["attributed"], 100)
        self.assertTrue((Path(payload["session_dir"]) / "parity.json").is_file())
        self.assertTrue((Path(payload["session_dir"]) / "validity" / "validity.json").is_file())

        _, config, _ = self.make_backend_calls[0]
        self.assertEqual(config.kind, "parity")
        self.assertEqual(config.case_id, "falco")
        self.assertEqual(config.tool, "falco")
        self.assertEqual(self.backend.calls[-1], ("close",))

    def test_parity_requires_a_runtime_case(self) -> None:
        for case_id in (None, "base", "np", "A"):
            with self.subTest(case=case_id):
                argv = ("parity-test",) if case_id is None else ("parity-test", "--case", case_id)
                code, out, err = self.run_exec(*argv)
                self.assertEqual((code, out), (EXIT_USAGE, ""))
                self.assertIn("runtime case", err)
        self.assertEqual(self.make_backend_calls, [])
        self.assertFalse(self.data.exists())

    def test_parity_mismatch_exits_1_without_stderr(self) -> None:
        self.backend.fail_validity_cases["falco"] = 1
        code, out, err = self.run_exec("parity-test", "--case", "falco")
        self.assertEqual(code, EXIT_FAILED)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["status"], "failed")
        self.assertFalse(payload["passed"])
        self.assertFalse(payload["report"]["evaluation"]["passed"])


class AnalyzeCommandTests(unittest.TestCase):
    def test_analyze_command_writes_outputs(self) -> None:
        rows = minimal_windows_rows(4)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            csv_path = folder / "windows.csv"
            write_windows_csv(csv_path, rows)
            out_dir = folder / "analysis"
            code, out, err = run_cli(
                "analyze", "--windows", str(csv_path), "--out", str(out_dir),
                "--n-boot", "60", "--n-perm", "60", "--seed", "9",
            )
            self.assertEqual(code, EXIT_OK, err)
            self.assertIn("estimates.json", out)
            self.assertIn("estimates.md", out)
            payload = json.loads((out_dir / "estimates.json").read_text(encoding="utf-8"))
            self.assertEqual(
                payload["settings"],
                {"alpha": 0.05, "sesoi": 1.05, "n_boot": 60, "n_perm": 60, "seed": 9},
            )
            self.assertEqual(payload["primary"]["n_blocks"], 4)
            self.assertEqual(set(payload["primary"]["interactions"]), {"I_falco", "I_tetragon"})
            self.assertEqual(len(payload["primary"]["secondary_contrasts"]), 7)
            falco = payload["primary"]["interactions"]["I_falco"]
            self.assertAlmostEqual(falco["R"]["estimate"], 1.2, places=5)
            self.assertIn(
                "Primary outcome",
                (out_dir / "estimates.md").read_text(encoding="utf-8"),
            )

    def test_analyze_missing_file_returns_usage_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run_cli(
                "analyze", "--windows", str(Path(tmp) / "missing.csv"),
                "--out", str(Path(tmp) / "out"), "--n-boot", "10", "--n-perm", "10",
            )
            self.assertEqual(code, EXIT_USAGE)
            self.assertEqual(out, "")
            self.assertIn("error:", err)


class ExportCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.data = self.root / "data"
        block = self.data / "raw" / "blocks" / "block-001"
        write_json(block / "block.json", {"block_id": "block-001", "block_index": 1})
        self.run_path = block / "run-01-base"
        write_json(
            self.run_path / "run.json",
            {
                "run_id": "b001-r01-base",
                "block_id": "block-001",
                "block_index": 1,
                "case_id": "base",
                "network_policy": "off",
                "runtime": "none",
                "status": "valid",
                "attempt": 1,
            },
        )
        self.window_path = self.run_path / "inter"
        write_json(
            self.window_path / "window.json",
            {
                "run_id": "b001-r01-base",
                "block_id": "block-001",
                "case_id": "base",
                "window_id": "inter",
                "topology": "inter-node",
                "order_in_run": 1,
                "attempt": 1,
                "qps_target": 60.0,
                "event_rate_target": 10.0,
                "measurement_seconds": 120.0,
                "started_at_ns": 1_790_000_000_000_000_000,
                "ended_at_ns": 1_790_000_120_000_000_000,
                "status": "valid",
                "failure_reasons": [],
            },
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_export_defaults_to_processed_dir(self) -> None:
        with mock.patch(
            "bench.cli.make_backend", side_effect=AssertionError("cluster must not be used")
        ):
            code, out, err = run_cli("--repo-root", str(self.root), "export")
        self.assertEqual(code, EXIT_OK, err)
        self.assertEqual(err, "")
        payload = json.loads(out)
        out_dir = self.data / "processed"
        self.assertEqual(payload["command"], "export")
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["data_root"], str(self.data))
        self.assertEqual(payload["out"], str(out_dir))
        self.assertEqual(
            payload["counts"],
            {"blocks": 1, "runs": 1, "windows": 1, "events": 0, "detections": 0},
        )
        self.assertEqual(
            payload["files"],
            {
                "windows_csv": str(out_dir / "windows.csv"),
                "events_csv": str(out_dir / "events.csv"),
                "detections_jsonl": str(out_dir / "detections.jsonl"),
            },
        )
        for path in payload["files"].values():
            self.assertTrue(Path(path).is_file(), path)
        with (out_dir / "windows.csv").open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            self.assertEqual(tuple(reader.fieldnames or []), WINDOWS_COLUMNS)
            rows = list(reader)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["run_id"], "b001-r01-base")
        self.assertEqual(rows[0]["gate_status"], "valid")
        self.assertEqual(rows[0]["latency_p95_ms"], "")
        self.assertEqual(rows[0]["case_id"], "base")
        events_header = (out_dir / "events.csv").read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(tuple(events_header.split(",")), EVENTS_COLUMNS)
        self.assertEqual((out_dir / "detections.jsonl").read_text(encoding="utf-8"), "")

    def test_export_custom_out_relative_to_repo_root(self) -> None:
        code, out, err = run_cli(
            "--repo-root", str(self.root), "export", "--out", "exports/run-1"
        )
        self.assertEqual(code, EXIT_OK, err)
        payload = json.loads(out)
        target = self.root / "exports" / "run-1"
        self.assertEqual(payload["out"], str(target))
        self.assertTrue((target / "windows.csv").is_file())
        self.assertTrue((target / "events.csv").is_file())
        self.assertTrue((target / "detections.jsonl").is_file())
        self.assertFalse((self.data / "processed").exists())

    def test_export_corrupt_raw_file_exits_failed(self) -> None:
        (self.run_path / "run.json").write_text("{broken", encoding="utf-8")
        code, out, err = run_cli("--repo-root", str(self.root), "export")
        self.assertEqual(code, EXIT_FAILED)
        self.assertEqual(out, "")
        self.assertIn("error:", err)
        self.assertIn("run.json", err)
        self.assertFalse((self.data / "processed" / "windows.csv").exists())

    def test_export_invalid_window_json_exits_failed(self) -> None:
        (self.window_path / "window.json").write_text("[]", encoding="utf-8")
        code, out, err = run_cli("--repo-root", str(self.root), "export")
        self.assertEqual(code, EXIT_FAILED)
        self.assertEqual(out, "")
        self.assertIn("window.json", err)
        self.assertIn("must be an object", err)


class EntryPointTests(unittest.TestCase):
    def test_python_m_bench_validate(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "bench", "validate"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["matrix_id"], "v2-2x3")
        self.assertEqual(len(payload["cases"]), 6)

    def test_python_m_bench_version(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "bench", "--version"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(__version__, result.stdout)

    def test_analysis_entry_script(self) -> None:
        rows = minimal_windows_rows(4)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            csv_path = folder / "windows.csv"
            write_windows_csv(csv_path, rows)
            out_dir = folder / "analysis"
            result = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "analysis" / "analyze.py"),
                    "--windows", str(csv_path),
                    "--out", str(out_dir),
                    "--n-boot", "60",
                    "--n-perm", "60",
                    "--seed", "9",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((out_dir / "estimates.json").is_file())
            self.assertTrue((out_dir / "estimates.md").is_file())

    def test_official_wrapper_file(self) -> None:
        wrapper = REPO_ROOT / "scripts" / "run-experiment.sh"
        text = wrapper.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
        self.assertIn("set -Eeuo pipefail", text)
        self.assertIn("PYTHON_BIN", text)
        self.assertIn('-m bench "$@"', text)


if __name__ == "__main__":
    unittest.main()
