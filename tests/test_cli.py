"""Tests for bench.cli, the module entry point, and the official wrapper.

No test in this file needs a Kubernetes cluster: execution subcommands must
return EXIT_NOT_AVAILABLE (3) without touching anything.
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
from pathlib import Path
from unittest import mock

import yaml

from bench import __version__
from bench.cli import EXIT_NOT_AVAILABLE, EXIT_OK, EXIT_USAGE, main
from bench.design import (
    WINDOW_INTER_FIRST,
    WINDOW_INTRA_FIRST,
    plan_main_block,
    plan_sweep_block,
)
from bench.layout import write_json
from bench.matrix import DEFAULT_MATRIX_PATH, REPO_ROOT, load_design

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


class ExecuteStubTests(unittest.TestCase):
    def assert_stub(self, *argv: str) -> None:
        code, out, err = run_cli(*argv)
        self.assertEqual(code, EXIT_NOT_AVAILABLE, err)
        self.assertEqual(out, "")
        self.assertIn("Phase 2.2", err)
        self.assertIn("no experiment was executed", err)

    def test_execution_commands_return_not_available(self) -> None:
        self.assert_stub("run-block", "--index", "1")
        self.assert_stub("run-block", "--index", "3", "--kind", "confirmatory", "--blocks", "6")
        self.assert_stub("run-sweep-block", "--index", "1")
        self.assert_stub("run-pilot")
        self.assert_stub("run-pilot", "--blocks", "4")
        self.assert_stub("run-confirmatory", "--blocks", "2")
        self.assert_stub("run-confirmatory", "--blocks", "6")
        self.assert_stub("calibrate-qps", "--topology", "inter")
        self.assert_stub("calibrate-qps", "--topology", "intra")
        self.assert_stub("parity-test")
        self.assert_stub("parity-test", "--case", "falco")
        self.assert_stub("parity-test", "--case", "np-tetragon")

    def test_execution_validation_errors(self) -> None:
        cases = [
            (("run-block", "--index", "0"), "index"),
            (("run-sweep-block", "--index", "-1"), "index"),
            (("run-confirmatory", "--blocks", "3"), "even"),
            (("run-confirmatory", "--blocks", "0"), "even"),
            (("parity-test", "--case", "base"), "runtime case"),
            (("parity-test", "--case", "np"), "runtime case"),
            (("parity-test", "--case", "A"), "runtime case"),
        ]
        for argv, needle in cases:
            with self.subTest(argv=argv):
                code, out, err = run_cli(*argv)
                self.assertEqual(code, EXIT_USAGE)
                self.assertEqual(out, "")
                self.assertIn(needle, err)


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
