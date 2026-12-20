"""Tests for seeded block planning and counterbalancing (protocol §8)."""

from __future__ import annotations

import unittest
from collections import Counter

from bench.design import (
    DesignError,
    WINDOW_INTER_FIRST,
    WINDOW_INTRA_FIRST,
    assign_window_orders,
    confirmatory_window_orders,
    derive_seed,
    pilot_window_orders,
    plan_main_block,
    plan_sweep_block,
    seeded_permutation,
)
from bench.matrix import load_design


class DesignTests(unittest.TestCase):
    def setUp(self) -> None:
        self.design = load_design()

    def test_seed_derivation_is_deterministic(self) -> None:
        a = derive_seed("master", "case_order", 1)
        b = derive_seed("master", "case_order", 1)
        c = derive_seed("master", "case_order", 2)
        d = derive_seed("other", "case_order", 1)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertNotEqual(a, d)
        self.assertTrue(0 <= a < 2**63)

    def test_permutation_is_deterministic_and_complete(self) -> None:
        ids = self.design.case_ids
        first = seeded_permutation(ids, 12345)
        second = seeded_permutation(ids, 12345)
        self.assertEqual(first, second)
        self.assertEqual(sorted(first), sorted(ids))
        self.assertNotEqual(first, list(ids))  # practically certain for 6! orderings

    def test_confirmatory_window_orders_are_balanced(self) -> None:
        for n in (2, 4, 6, 10):
            orders = confirmatory_window_orders(range(1, n + 1), order_seed=7)
            counts = Counter(orders.values())
            self.assertEqual(counts[WINDOW_INTER_FIRST], n // 2)
            self.assertEqual(counts[WINDOW_INTRA_FIRST], n // 2)
            self.assertEqual(confirmatory_window_orders(range(1, n + 1), order_seed=7), orders)

    def test_confirmatory_requires_even_count(self) -> None:
        with self.assertRaises(DesignError):
            confirmatory_window_orders([1, 2, 3], order_seed=1)

    def test_pilot_window_orders_alternate(self) -> None:
        orders = pilot_window_orders([1, 2, 3, 4, 5], coin_seed=99)
        values = [orders[i] for i in range(1, 6)]
        for a, b in zip(values, values[1:]):
            self.assertNotEqual(a, b)
        self.assertEqual(pilot_window_orders([1, 2, 3, 4, 5], coin_seed=99), orders)

    def test_assign_window_orders_confirmatory_and_pilot(self) -> None:
        conf = assign_window_orders(range(1, 5), kind="confirmatory", master_seed="s")
        self.assertEqual(Counter(conf.values()), Counter({WINDOW_INTER_FIRST: 2, WINDOW_INTRA_FIRST: 2}))
        pilot = assign_window_orders(range(1, 4), kind="pilot", master_seed="s")
        self.assertEqual(len(pilot), 3)
        with self.assertRaises(DesignError):
            assign_window_orders(range(1, 4), kind="other", master_seed="s")

    def test_plan_main_block_structure(self) -> None:
        plan = plan_main_block(
            self.design,
            block_index=3,
            master_seed="pilot-seed",
            window_order=WINDOW_INTRA_FIRST,
            kind="pilot",
            orchestrator_version="test",
            git_commit="abc123",
        )
        self.assertEqual(plan["block_id"], "block-003")
        self.assertEqual(plan["block_index"], 3)
        self.assertEqual(plan["matrix_id"], "v2-2x3")
        self.assertEqual(plan["kind"], "pilot")
        self.assertEqual(plan["window_order"], WINDOW_INTRA_FIRST)
        self.assertEqual(plan["git_commit"], "abc123")
        self.assertEqual(sorted(plan["case_order"]), sorted(self.design.case_ids))
        self.assertEqual(len(plan["runs"]), 6)
        self.assertEqual([r["run_index"] for r in plan["runs"]], [1, 2, 3, 4, 5, 6])
        self.assertEqual([r["case_id"] for r in plan["runs"]], plan["case_order"])
        self.assertEqual(plan["runs"][0]["run_id"], f"b003-r01-{plan['case_order'][0]}")
        self.assertEqual(plan["runs"][0]["run_dir"], f"run-01-{plan['case_order'][0]}")

    def test_plan_main_block_rejects_bad_arguments(self) -> None:
        with self.assertRaises(DesignError):
            plan_main_block(self.design, block_index=1, master_seed="s", window_order="sideways")
        with self.assertRaises(DesignError):
            plan_main_block(self.design, block_index=0, master_seed="s", window_order=WINDOW_INTER_FIRST)

    def test_plan_sweep_block_structure(self) -> None:
        plan = plan_sweep_block(self.design, block_index=1, master_seed="sweep-seed")
        self.assertEqual(plan["kind"], "sweep")
        self.assertEqual(plan["window_order"], "inter-only")
        self.assertEqual(len(plan["runs"]), len(self.design.sweep_cases) * len(self.design.sweep_rates))
        combos = {(r["case_id"], r["rate_exec_per_s"]) for r in plan["runs"]}
        expected = {(c, r) for c in self.design.sweep_cases for r in self.design.sweep_rates}
        self.assertEqual(combos, expected)
        for run in plan["runs"]:
            self.assertEqual(run["run_dir"], f"run-{run['run_index']:02d}-{run['case_id']}-r{run['rate_exec_per_s']}")
            self.assertTrue(run["run_id"].endswith(f"-r{run['rate_exec_per_s']}"))


if __name__ == "__main__":
    unittest.main()
