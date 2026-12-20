"""Tests for experiments/matrix.yaml loading and validation."""

from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

import yaml

from bench.matrix import DEFAULT_MATRIX_PATH, MatrixError, load_design


def _raw() -> dict:
    with DEFAULT_MATRIX_PATH.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


class MatrixTests(unittest.TestCase):
    def test_repository_matrix_is_valid(self) -> None:
        design = load_design()
        self.assertEqual(design.matrix_id, "v2-2x3")
        self.assertEqual(len(design.cases), 6)
        self.assertEqual(len(design.interactions), 2)
        self.assertEqual(len(design.secondary_contrasts), 7)
        self.assertEqual(design.baseline_case_id, "base")
        self.assertEqual(design.runtime_case_ids, ("falco", "tetragon", "np-falco", "np-tetragon"))
        self.assertEqual(design.sweep_cases, ("np-falco", "np-tetragon"))
        self.assertEqual(design.sweep_rates, (10, 50, 100, 250, 500, 1000))

    def test_grid_is_complete_and_unique(self) -> None:
        design = load_design()
        cells = {(c.network_policy, c.runtime) for c in design.cases}
        self.assertEqual(len(cells), 6)
        self.assertEqual(design.case_for("on", "falco").id, "np-falco")
        self.assertEqual(design.case_for("off", "tetragon").id, "tetragon")
        self.assertEqual(design.case_for("on", "none").id, "np")

    def test_interaction_cells_are_consistent(self) -> None:
        design = load_design()
        falco = design.interaction("falco")
        self.assertEqual(
            (falco.combined, falco.network_policy_only, falco.runtime_only, falco.baseline),
            ("np-falco", "np", "falco", "base"),
        )
        self.assertEqual(falco.multiplicative_id, "R_falco")
        self.assertEqual(falco.log_contrast_id, "theta_falco")

    def test_duplicate_case_id_is_rejected(self) -> None:
        raw = _raw()
        raw["cases"].append(copy.deepcopy(raw["cases"][0]))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "matrix.yaml"
            path.write_text(yaml.safe_dump(raw), encoding="utf-8")
            with self.assertRaises(MatrixError):
                load_design(path)

    def test_missing_grid_cell_is_rejected(self) -> None:
        raw = _raw()
        raw["cases"] = [c for c in raw["cases"] if c["id"] != "np-tetragon"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "matrix.yaml"
            path.write_text(yaml.safe_dump(raw), encoding="utf-8")
            with self.assertRaises(MatrixError):
                load_design(path)

    def test_wrong_interaction_cell_is_rejected(self) -> None:
        raw = _raw()
        raw["interactions"][0]["cells"]["runtime_only"] = "tetragon"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "matrix.yaml"
            path.write_text(yaml.safe_dump(raw), encoding="utf-8")
            with self.assertRaises(MatrixError):
                load_design(path)

    def test_calico_in_primary_design_is_rejected(self) -> None:
        raw = _raw()
        raw["design"]["fixed"]["calico_primary_design"] = "included"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "matrix.yaml"
            path.write_text(yaml.safe_dump(raw), encoding="utf-8")
            with self.assertRaises(MatrixError):
                load_design(path)


if __name__ == "__main__":
    unittest.main()
