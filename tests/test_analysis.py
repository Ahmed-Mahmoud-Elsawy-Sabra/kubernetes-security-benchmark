"""Tests for the analysis driver (prereg §§3.3, 3.11; protocol §12.2)."""

from __future__ import annotations

import csv
import json
import math
import tempfile
import unittest
from pathlib import Path

from bench.analysis import (
    AnalysisError,
    analyze_rows,
    analyze_windows_csv,
    load_windows,
    render_markdown,
)
from bench.matrix import load_design

WINDOWS_COLUMNS = [
    "run_id",
    "block_id",
    "block_index",
    "case_id",
    "network_policy",
    "runtime",
    "topology",
    "window_id",
    "order_in_run",
    "attempt",
    "gate_status",
    "latency_p95_ms",
    "http_error_pct",
    "qps_target",
    "qps_achieved",
]


def synthetic_experiment(n_blocks: int = 8, *, intra_scale: float = 0.5):
    """Return ``(rows, expected)`` for a synthetic 2x3 experiment.

    ``expected`` holds the per-block interaction ratios and additive
    interactions computed directly from the generative values, so the tests
    can check the software against the preregistered formulas.
    """
    design = load_design()
    rows: list[dict[str, str]] = []
    expected: dict[str, dict[str, float]] = {
        "falco_ratio": {},
        "tetragon_ratio": {},
        "falco_additive_inter": {},
        "tetragon_additive_inter": {},
    }
    for b in range(1, n_blocks + 1):
        # Block-level common shift; cancels in both interaction contrasts.
        level = 10.0 * (1.0 + 0.02 * (b - (n_blocks + 1) / 2.0))
        r_falco = 1.2 + 0.004 * ((b % 3) - 1)
        r_tetragon = 1.05 + 0.003 * (((b % 2) * 2) - 1)
        cells = {
            "base": level,
            "np": 1.10 * level,
            "falco": 1.05 * level,
            "tetragon": 1.02 * level,
            "np-falco": 1.10 * 1.05 * r_falco * level,
            "np-tetragon": 1.10 * 1.02 * r_tetragon * level,
        }
        block_id = f"block-{b:03d}"
        expected["falco_ratio"][block_id] = r_falco
        expected["tetragon_ratio"][block_id] = r_tetragon
        expected["falco_additive_inter"][block_id] = (
            cells["np-falco"] - cells["np"] - cells["falco"] + cells["base"]
        )
        expected["tetragon_additive_inter"][block_id] = (
            cells["np-tetragon"] - cells["np"] - cells["tetragon"] + cells["base"]
        )
        for case in design.cases:
            for topology, window_id, scale in (
                ("inter-node", "inter", 1.0),
                ("intra-node", "intra", intra_scale),
            ):
                rows.append(
                    {
                        "run_id": f"b{b:03d}-r01-{case.id}",
                        "block_id": block_id,
                        "block_index": str(b),
                        "case_id": case.id,
                        "network_policy": case.network_policy,
                        "runtime": case.runtime,
                        "topology": topology,
                        "window_id": window_id,
                        "order_in_run": "1" if window_id == "inter" else "2",
                        "attempt": "1",
                        "gate_status": "valid",
                        "latency_p95_ms": f"{cells[case.id] * scale:.12f}",
                        "http_error_pct": "0.0",
                        "qps_target": "100.0",
                        "qps_achieved": "99.6",
                    }
                )
    return rows, expected


def write_windows_csv(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=WINDOWS_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column, "") for column in WINDOWS_COLUMNS})


class AnalysisRowsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.design = load_design()
        cls.rows, cls.expected = synthetic_experiment(8)

    def _report(self, rows=None, **overrides):
        options = {"n_boot": 150, "n_perm": 150, "seed": 11}
        options.update(overrides)
        return analyze_rows(self.rows if rows is None else rows, self.design, **options)

    def test_primary_interactions_match_preregistered_formulas(self) -> None:
        report = self._report()
        self.assertEqual(report["matrix_id"], "v2-2x3")
        self.assertEqual(report["n_valid_rows"], 8 * 6 * 2)
        self.assertEqual(report["n_non_valid_rows_ignored"], 0)
        self.assertEqual(len(report["blocks"]), 8)

        primary = report["primary"]
        self.assertEqual(primary["outcome"], "http_p95_latency_ms")
        self.assertEqual(primary["window_id"], "inter")
        self.assertEqual(primary["n_blocks"], 8)
        self.assertEqual(set(primary["interactions"]), {"I_falco", "I_tetragon"})

        for tool in ("falco", "tetragon"):
            result = primary["interactions"][f"I_{tool}"]
            ratio_by_block = self.expected[f"{tool}_ratio"]
            log_by_block = {block_id: math.log(ratio) for block_id, ratio in ratio_by_block.items()}
            expected_theta = sum(log_by_block.values()) / len(log_by_block)

            self.assertEqual(result["status"], "ok")
            self.assertEqual(result["n_blocks"], 8)
            self.assertEqual(result["missing_blocks"], [])
            self.assertAlmostEqual(result["theta"]["estimate"], expected_theta, places=9)
            self.assertAlmostEqual(result["R"]["estimate"], math.exp(expected_theta), places=7)
            for block_id, theta_b in result["theta_per_block"].items():
                self.assertAlmostEqual(theta_b, log_by_block[block_id], places=5)
            self.assertLess(result["theta"]["ci_low"], result["theta"]["estimate"])
            self.assertGreater(result["theta"]["ci_high"], result["theta"]["estimate"])
            self.assertLess(result["R"]["ci_low"], result["R"]["estimate"])
            self.assertGreater(result["R"]["ci_high"], result["R"]["estimate"])
            self.assertEqual(result["decision"], "super-additive")
            self.assertLess(result["randomization_p"], 0.05)
            self.assertGreaterEqual(result["p_holm"], result["randomization_p"])
            self.assertLessEqual(result["p_holm"], 1.0)

        falco = primary["interactions"]["I_falco"]
        self.assertAlmostEqual(falco["R"]["estimate"], 1.2, delta=0.01)
        expected_additive = sum(self.expected["falco_additive_inter"].values()) / 8
        self.assertAlmostEqual(falco["additive_ms"]["estimate"], expected_additive, places=4)
        self.assertTrue(falco["additive_ms"]["interpretive_only"])
        self.assertLess(falco["additive_ms"]["ci_low"], falco["additive_ms"]["estimate"])
        self.assertGreater(falco["additive_ms"]["ci_high"], falco["additive_ms"]["estimate"])

        tetragon = primary["interactions"]["I_tetragon"]
        self.assertAlmostEqual(tetragon["R"]["estimate"], 1.05, delta=0.01)
        expected_tetragon_additive = sum(self.expected["tetragon_additive_inter"].values()) / 8
        self.assertAlmostEqual(tetragon["additive_ms"]["estimate"], expected_tetragon_additive, places=4)

    def test_secondary_topology_scales_latency_not_ratio(self) -> None:
        report = self._report()
        secondary = report["secondary_topology"]
        self.assertEqual(secondary["outcome"], "intra_http_p95_latency_ms")
        self.assertEqual(secondary["window_id"], "intra")
        self.assertEqual(secondary["n_blocks"], 8)
        for tool in ("falco", "tetragon"):
            primary_result = report["primary"]["interactions"][f"I_{tool}"]
            intra_result = secondary["interactions"][f"I_{tool}"]
            self.assertAlmostEqual(
                intra_result["R"]["estimate"], primary_result["R"]["estimate"], places=5
            )
            self.assertAlmostEqual(
                intra_result["additive_ms"]["estimate"],
                0.5 * primary_result["additive_ms"]["estimate"],
                places=4,
            )
            self.assertEqual(intra_result["decision"], "super-additive")

        self.assertEqual(set(report["secondary_contrasts"]), {"inter", "intra"})

    def test_seven_secondary_contrasts_with_holm(self) -> None:
        report = self._report()
        ids = [contrast.id for contrast in self.design.secondary_contrasts]
        self.assertEqual(len(ids), 7)
        for topology in ("inter", "intra"):
            contrasts = report["secondary_contrasts"][topology]
            self.assertEqual(list(contrasts), ids)
            for contrast_id in ids:
                result = contrasts[contrast_id]
                self.assertEqual(result["status"], "ok")
                self.assertIn("ci_low", result)
                self.assertIn("ci_high", result)
                self.assertIn("randomization_p", result)
                self.assertIn("p_holm", result)
                self.assertLessEqual(result["ci_low"], result["estimate"])
                self.assertGreaterEqual(result["ci_high"], result["estimate"])
                self.assertGreaterEqual(result["p_holm"], result["randomization_p"] - 1e-12)

        # Y(np) - Y(base) = 0.10 * level and the mean block level is 10.0 ms.
        effect_np = report["primary"]["secondary_contrasts"]["effect_np"]
        self.assertAlmostEqual(effect_np["estimate"], 1.0, places=4)
        self.assertLess(effect_np["randomization_p"], 0.05)

    def test_non_valid_rows_are_ignored_not_imputed(self) -> None:
        baseline = self._report()
        rows = [dict(row) for row in self.rows]
        invalid = dict(rows[0])
        invalid.update({"gate_status": "invalid", "latency_p95_ms": "-1", "notes": "G5 failed"})
        rows.append(invalid)
        failed = dict(rows[0])
        failed.update(
            {
                "gate_status": "failed",
                "case_id": "not-a-case",
                "block_index": "99",
                "latency_p95_ms": "not-a-number",
            }
        )
        rows.append(failed)

        report = self._report(rows=rows)
        self.assertEqual(report["n_valid_rows"], baseline["n_valid_rows"])
        self.assertEqual(report["n_non_valid_rows_ignored"], 2)
        self.assertEqual(report["blocks"], baseline["blocks"])
        self.assertNotIn("block-099", report["blocks"])
        self.assertEqual(report["primary"]["interactions"], baseline["primary"]["interactions"])
        self.assertEqual(
            report["secondary_contrasts"], baseline["secondary_contrasts"]
        )

    def test_duplicate_valid_row_is_rejected(self) -> None:
        rows = [dict(row) for row in self.rows]
        rows.append(dict(rows[0]))
        with self.assertRaisesRegex(AnalysisError, "duplicate valid row"):
            self._report(rows=rows)

    def test_unknown_case_in_valid_row_is_rejected(self) -> None:
        rows = [dict(row) for row in self.rows]
        rows[0]["case_id"] = "case-e"
        with self.assertRaisesRegex(AnalysisError, "unknown case_id"):
            self._report(rows=rows)

    def test_malformed_valid_rows_are_rejected(self) -> None:
        cases = [
            ("latency_p95_ms", "0"),
            ("latency_p95_ms", "-3.5"),
            ("latency_p95_ms", "nan"),
            ("latency_p95_ms", "fast"),
            ("block_index", "x"),
            ("block_index", "0"),
            ("topology", "sideways"),
        ]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                rows = [dict(row) for row in self.rows]
                rows[0][field] = value
                with self.assertRaises(AnalysisError):
                    self._report(rows=rows)

    def test_only_inter_topology_leaves_secondary_empty(self) -> None:
        rows = [row for row in self.rows if row["window_id"] == "inter"]
        report = self._report(rows=rows)
        self.assertEqual(report["primary"]["n_blocks"], 8)
        self.assertEqual(report["secondary_topology"]["n_blocks"], 0)
        for result in report["secondary_topology"]["interactions"].values():
            self.assertEqual(result["status"], "no-complete-blocks")
            self.assertNotIn("R", result)
            self.assertNotIn("p_holm", result)
        for result in report["secondary_topology"]["secondary_contrasts"].values():
            self.assertEqual(result["status"], "no-complete-blocks")

    def test_single_block_gives_point_estimate_without_ci(self) -> None:
        rows = [row for row in self.rows if row["block_index"] == "1"]
        report = self._report(rows=rows)
        primary = report["primary"]
        self.assertEqual(primary["n_blocks"], 1)
        falco = primary["interactions"]["I_falco"]
        self.assertEqual(falco["status"], "insufficient-blocks")
        self.assertAlmostEqual(
            falco["R"]["estimate"], self.expected["falco_ratio"]["block-001"], places=5
        )
        self.assertNotIn("ci_low", falco["R"])
        self.assertNotIn("decision", falco)
        self.assertNotIn("additive_ms", falco)
        self.assertIn("p_holm", falco)
        self.assertEqual(
            primary["secondary_contrasts"]["effect_np"]["status"], "insufficient-blocks"
        )

    def test_render_markdown_contains_preregistered_sections(self) -> None:
        rows, _ = synthetic_experiment(4)
        report = analyze_rows(rows, self.design, n_boot=80, n_perm=80, seed=3)
        text = render_markdown(report)
        self.assertIn("# Estimates", text)
        self.assertIn("## Primary outcome — inter-node HTTP p95", text)
        self.assertIn("## Secondary topology — intra-node HTTP p95", text)
        self.assertIn("interpretive only", text)
        self.assertIn("| `I_falco` |", text)
        self.assertIn("| `I_tetragon` |", text)
        self.assertIn("super-additive", text)
        for contrast in self.design.secondary_contrasts:
            self.assertIn(f"| `{contrast.id}` |", text)


class AnalysisCsvTests(unittest.TestCase):
    def test_load_windows_requires_columns_and_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "windows.csv"
            path.write_text("block_index,case_id\n1,base\n", encoding="utf-8")
            with self.assertRaisesRegex(AnalysisError, "missing required columns"):
                load_windows(path)
            path.write_text("", encoding="utf-8")
            with self.assertRaisesRegex(AnalysisError, "empty CSV"):
                load_windows(path)
            with self.assertRaises(FileNotFoundError):
                load_windows(Path(tmp) / "does-not-exist.csv")

    def test_load_windows_accepts_utf8_bom(self) -> None:
        header = ",".join(WINDOWS_COLUMNS)
        row = (
            "b001-r01-base,block-001,1,base,off,none,inter-node,inter,1,1,valid,10.0,0,100,99"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "windows.csv"
            path.write_text(f"{header}\n{row}\n", encoding="utf-8-sig")
            loaded = load_windows(path)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0]["case_id"], "base")

    def test_analyze_windows_csv_writes_json_and_markdown(self) -> None:
        design = load_design()
        rows, _ = synthetic_experiment(8)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            csv_path = folder / "windows.csv"
            write_windows_csv(csv_path, rows)
            loaded = load_windows(csv_path)
            self.assertEqual(len(loaded), 8 * 6 * 2)

            out_dir = folder / "analysis"
            json_path, md_path = analyze_windows_csv(
                csv_path, out_dir, design=design, n_boot=80, n_perm=80, seed=5
            )
            self.assertEqual(json_path, out_dir / "estimates.json")
            self.assertEqual(md_path, out_dir / "estimates.md")
            self.assertTrue(json_path.is_file())
            self.assertTrue(md_path.is_file())

            payload = json.loads(json_path.read_text(encoding="utf-8"))
            expected_report = analyze_rows(loaded, design, n_boot=80, n_perm=80, seed=5)
            self.assertEqual(payload, expected_report)
            self.assertAlmostEqual(
                payload["primary"]["interactions"]["I_falco"]["R"]["estimate"], 1.2, delta=0.01
            )
            markdown = md_path.read_text(encoding="utf-8")
            self.assertIn("# Estimates", markdown)
            self.assertIn("`I_falco`", markdown)
            self.assertIn("Secondary topology", markdown)


if __name__ == "__main__":
    unittest.main()
