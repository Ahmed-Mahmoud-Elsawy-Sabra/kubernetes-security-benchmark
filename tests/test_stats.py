"""Tests for estimands and inference (prereg §§3.3, 3.11)."""

from __future__ import annotations

import math
import unittest

from bench.matrix import Contrast, load_design
from bench.stats import (
    DECISION_EQUIVALENCE,
    DECISION_INCONCLUSIVE,
    DECISION_SUB,
    DECISION_SUPER,
    BlockObservation,
    StatsError,
    additive_interaction_contrast,
    bca_mean_interval,
    contrast_analysis,
    decision_for_ratio,
    holm_adjust,
    interaction_analysis,
    log_interaction_contrast,
    parse_linear_contrast,
    randomization_signflip_pvalue,
    ratio_of_ratios,
)


class EstimandMathTests(unittest.TestCase):
    def setUp(self) -> None:
        self.design = load_design()
        self.falco = self.design.interaction("falco")

    def test_log_interaction_contrast_equals_log_ratio_of_ratios(self) -> None:
        cells = {"base": 10.0, "np": 12.0, "falco": 11.0, "np-falco": 16.5}
        theta = log_interaction_contrast(cells, self.falco)
        self.assertAlmostEqual(theta, math.log(1.25), places=12)
        self.assertAlmostEqual(ratio_of_ratios(cells, self.falco), 1.25, places=12)
        self.assertAlmostEqual(math.exp(theta), ratio_of_ratios(cells, self.falco), places=12)

    def test_additive_interaction_contrast(self) -> None:
        cells = {"base": 10.0, "np": 12.0, "falco": 11.0, "np-falco": 16.5}
        self.assertAlmostEqual(additive_interaction_contrast(cells, self.falco), 16.5 - 12.0 - 11.0 + 10.0)

    def test_contrast_requires_positive_values_and_all_cells(self) -> None:
        with self.assertRaises(StatsError):
            log_interaction_contrast({"base": 10.0, "np": 12.0, "falco": 11.0}, self.falco)
        with self.assertRaises(StatsError):
            log_interaction_contrast({"base": 10.0, "np": 0.0, "falco": 11.0, "np-falco": 16.5}, self.falco)


class BootstrapAndRandomizationTests(unittest.TestCase):
    def test_bca_constant_values_degenerate_interval(self) -> None:
        low, high = bca_mean_interval([0.2, 0.2, 0.2, 0.2], n_boot=200, seed=1)
        self.assertAlmostEqual(low, 0.2, places=12)
        self.assertAlmostEqual(high, 0.2, places=12)

    def test_bca_requires_two_blocks(self) -> None:
        with self.assertRaises(StatsError):
            bca_mean_interval([0.1], n_boot=10, seed=1)

    def test_bca_interval_contains_mean_and_is_deterministic(self) -> None:
        values = [0.05, 0.12, 0.09, 0.15, 0.11, 0.08, 0.13, 0.10]
        first = bca_mean_interval(values, n_boot=500, seed=42)
        second = bca_mean_interval(values, n_boot=500, seed=42)
        self.assertEqual(first, second)
        mean = sum(values) / len(values)
        self.assertLess(first[0], mean)
        self.assertGreater(first[1], mean)

    def test_signflip_pvalue_detects_consistent_effect(self) -> None:
        p_strong = randomization_signflip_pvalue([0.5] * 8, n_perm=500, seed=3)
        self.assertLess(p_strong, 0.01)
        p_weak = randomization_signflip_pvalue([0.5, -0.5, 0.4, -0.4, 0.3, -0.3], n_perm=500, seed=3)
        self.assertGreater(p_weak, 0.2)

    def test_signflip_pvalue_is_deterministic(self) -> None:
        values = [0.1, -0.05, 0.07, 0.03, -0.02]
        self.assertEqual(
            randomization_signflip_pvalue(values, n_perm=300, seed=5),
            randomization_signflip_pvalue(values, n_perm=300, seed=5),
        )


class DecisionAndHolmTests(unittest.TestCase):
    def test_decision_rule(self) -> None:
        self.assertEqual(decision_for_ratio(1.10, 1.30, 1.05), DECISION_SUPER)
        self.assertEqual(decision_for_ratio(0.70, 0.90, 1.05), DECISION_SUB)
        self.assertEqual(decision_for_ratio(0.98, 1.03, 1.05), DECISION_EQUIVALENCE)
        self.assertEqual(decision_for_ratio(0.90, 1.20, 1.05), DECISION_INCONCLUSIVE)
        self.assertEqual(decision_for_ratio(1.00, 1.04, 1.05), DECISION_EQUIVALENCE)
        self.assertEqual(decision_for_ratio(1.02, 1.03, 1.05), DECISION_SUPER)
        self.assertEqual(decision_for_ratio(0.96, 1.04, 1.05), DECISION_EQUIVALENCE)
        self.assertEqual(decision_for_ratio(1.0 / 1.05, 1.05, 1.05), DECISION_EQUIVALENCE)
        # 0.95 is below 1/S = 1/1.05 ≈ 0.9524, so the CI is not fully inside the SESOI bounds.
        self.assertEqual(decision_for_ratio(0.95, 1.05, 1.05), DECISION_INCONCLUSIVE)
        self.assertEqual(decision_for_ratio(0.94, 1.04, 1.05), DECISION_INCONCLUSIVE)

    def test_holm_adjust_known_example(self) -> None:
        adjusted = holm_adjust({"a": 0.01, "b": 0.04, "c": 0.03})
        self.assertAlmostEqual(adjusted["a"], 0.03)
        self.assertAlmostEqual(adjusted["c"], 0.06)
        self.assertAlmostEqual(adjusted["b"], 0.06)

    def test_holm_caps_at_one_and_preserves_keys(self) -> None:
        adjusted = holm_adjust({"x": 0.8, "y": 0.9})
        self.assertEqual(set(adjusted), {"x", "y"})
        self.assertEqual(adjusted["x"], 1.0)
        self.assertEqual(adjusted["y"], 1.0)


class InteractionAnalysisTests(unittest.TestCase):
    def setUp(self) -> None:
        self.design = load_design()
        self.falco = self.design.interaction("falco")
        self.tetragon = self.design.interaction("tetragon")

    def _cells(self, factor: float, level: float = 10.0) -> dict[str, float]:
        return {
            "base": level,
            "np": level * 1.1,
            "falco": level * 1.05,
            "np-falco": level * 1.1 * 1.05 * factor,
            "tetragon": level * 1.02,
            "np-tetragon": level * 1.1 * 1.02,
        }

    def test_single_block_reports_insufficient_blocks(self) -> None:
        blocks = [BlockObservation("block-001", self._cells(1.25))]
        result = interaction_analysis(blocks, self.falco, outcome="inter", n_boot=100, n_perm=100, seed=1)
        self.assertEqual(result["status"], "insufficient-blocks")
        self.assertAlmostEqual(result["R"]["estimate"], 1.25, places=12)
        self.assertNotIn("decision", result)
        self.assertNotIn("ci_low", result["R"])

    def test_consistent_super_additive_effect(self) -> None:
        blocks = [BlockObservation(f"block-{i:03d}", self._cells(1.25, level=10.0 + 0.1 * i)) for i in range(1, 9)]
        result = interaction_analysis(blocks, self.falco, outcome="inter", n_boot=300, n_perm=300, seed=7)
        self.assertEqual(result["status"], "ok")
        self.assertAlmostEqual(result["R"]["estimate"], 1.25, places=10)
        self.assertGreater(result["R"]["ci_low"], 1.0)
        self.assertEqual(result["decision"], DECISION_SUPER)
        self.assertLess(result["randomization_p"], 0.05)
        self.assertAlmostEqual(result["theta"]["estimate"], math.log(1.25), places=10)
        self.assertTrue(result["additive_ms"]["interpretive_only"])

    def test_missing_cells_are_reported_not_imputed(self) -> None:
        cells = self._cells(1.25)
        del cells["np"]
        blocks = [BlockObservation("block-001", cells), BlockObservation("block-002", self._cells(1.25))]
        result = interaction_analysis(blocks, self.falco, outcome="inter", n_boot=100, n_perm=100, seed=1)
        self.assertEqual(result["missing_blocks"], ["block-001"])
        self.assertEqual(result["n_blocks"], 1)

    def test_no_blocks_returns_no_complete_blocks(self) -> None:
        result = interaction_analysis([], self.tetragon, outcome="inter", n_boot=10, n_perm=10)
        self.assertEqual(result["status"], "no-complete-blocks")


class SecondaryContrastTests(unittest.TestCase):
    def test_parse_linear_contrast(self) -> None:
        self.assertEqual(parse_linear_contrast("Y(np) - Y(base)"), {"np": 1.0, "base": -1.0})
        self.assertEqual(
            parse_linear_contrast("Y(np-falco) - Y(np) - Y(falco) + Y(base)"),
            {"np-falco": 1.0, "np": -1.0, "falco": -1.0, "base": 1.0},
        )
        with self.assertRaises(StatsError):
            parse_linear_contrast("np - base")
        with self.assertRaises(StatsError):
            parse_linear_contrast("Y(np) Y(base)")
        with self.assertRaises(StatsError):
            parse_linear_contrast("Y(np) - Y(np)")

    def test_contrast_analysis_mean_and_ci(self) -> None:
        contrast = Contrast(id="effect_np", contrast="Y(np) - Y(base)")
        blocks = [
            BlockObservation(f"block-{i:03d}", {"base": 10.0 + i, "np": 11.0 + i})
            for i in range(1, 9)
        ]
        result = contrast_analysis(blocks, contrast, outcome="inter", n_boot=300, n_perm=300, seed=11)
        self.assertEqual(result["status"], "ok")
        self.assertAlmostEqual(result["estimate"], 1.0, places=12)
        self.assertLessEqual(result["ci_low"], result["estimate"])
        self.assertGreaterEqual(result["ci_high"], result["estimate"])
        self.assertLess(result["randomization_p"], 0.05)


if __name__ == "__main__":
    unittest.main()
