"""Loader and validator for ``experiments/matrix.yaml``.

``experiments/matrix.yaml`` is the single source of truth for case IDs,
factor levels, interactions, and secondary contrasts (protocol §13.1:
"no hard-coded case names or IDs in scripts"). This module therefore
never hard-codes case identifiers: every identifier is read from the
matrix file and validated against the declared factor grid.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MATRIX_PATH = REPO_ROOT / "experiments" / "matrix.yaml"

REQUIRED_MULTIPLICATIVE_SUFFIX = ""


class MatrixError(ValueError):
    """Raised when the matrix file violates the design contract."""


@dataclass(frozen=True)
class Case:
    id: str
    network_policy: str
    runtime: str
    label: str = ""


@dataclass(frozen=True)
class Interaction:
    id: str
    multiplicative_id: str
    log_contrast_id: str
    runtime: str
    combined: str
    network_policy_only: str
    runtime_only: str
    baseline: str


@dataclass(frozen=True)
class Contrast:
    id: str
    contrast: str


@dataclass(frozen=True)
class Design:
    matrix_id: str
    title: str
    status: str
    network_policy_levels: tuple[str, ...]
    runtime_levels: tuple[str, ...]
    cases: tuple[Case, ...]
    interactions: tuple[Interaction, ...]
    secondary_contrasts: tuple[Contrast, ...]
    sweep_cases: tuple[str, ...]
    sweep_rates: tuple[int, ...]
    raw: Mapping[str, Any]

    # -- convenience lookups ------------------------------------------------
    def case(self, case_id: str) -> Case:
        for case in self.cases:
            if case.id == case_id:
                return case
        raise KeyError(f"unknown case id: {case_id!r}")

    def case_for(self, network_policy: str, runtime: str) -> Case:
        for case in self.cases:
            if case.network_policy == network_policy and case.runtime == runtime:
                return case
        raise KeyError(f"no case for network_policy={network_policy!r} runtime={runtime!r}")

    @property
    def case_ids(self) -> tuple[str, ...]:
        return tuple(case.id for case in self.cases)

    @property
    def runtime_case_ids(self) -> tuple[str, ...]:
        return tuple(case.id for case in self.cases if case.runtime != "none")

    @property
    def baseline_case_id(self) -> str:
        return self.case_for("off", "none").id

    def interaction(self, tool: str) -> Interaction:
        for inter in self.interactions:
            if inter.runtime == tool:
                return inter
        raise KeyError(f"no interaction for runtime {tool!r}")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise MatrixError(message)


def load_design(path: str | Path | None = None) -> Design:
    """Read and validate the matrix file, returning an immutable ``Design``."""

    matrix_path = Path(path) if path is not None else DEFAULT_MATRIX_PATH
    with matrix_path.open("r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle)
    _require(isinstance(raw, dict), "matrix root must be a mapping")

    matrix_id = raw.get("matrix_id")
    _require(isinstance(matrix_id, str) and matrix_id.strip() != "", "matrix_id is required")

    design = raw.get("design") or {}
    factors = design.get("factors") or {}
    np_levels = tuple((factors.get("network_policy") or {}).get("levels") or ())
    rt_levels = tuple((factors.get("runtime") or {}).get("levels") or ())
    _require(np_levels == ("off", "on"), f"network_policy levels must be ('off','on'), got {np_levels}")
    _require(rt_levels == ("none", "falco", "tetragon"), f"runtime levels must be ('none','falco','tetragon'), got {rt_levels}")

    fixed = design.get("fixed") or {}
    _require(fixed.get("cni") == "cilium", "design.fixed.cni must be 'cilium'")
    _require(fixed.get("calico_primary_design") == "excluded", "design.fixed.calico_primary_design must be 'excluded'")
    _require(fixed.get("runtime_mode") == "observation_only", "design.fixed.runtime_mode must be 'observation_only'")

    cases_raw = raw.get("cases") or []
    cases: list[Case] = []
    seen_ids: set[str] = set()
    for entry in cases_raw:
        case = Case(
            id=str(entry["id"]),
            network_policy=str(entry["network_policy"]),
            runtime=str(entry["runtime"]),
            label=str(entry.get("label", "")),
        )
        _require(case.id not in seen_ids, f"duplicate case id: {case.id!r}")
        seen_ids.add(case.id)
        _require(case.network_policy in np_levels, f"case {case.id!r} has unknown network_policy {case.network_policy!r}")
        _require(case.runtime in rt_levels, f"case {case.id!r} has unknown runtime {case.runtime!r}")
        cases.append(case)

    expected_cells = {(np, rt) for np in np_levels for rt in rt_levels}
    observed_cells = [(case.network_policy, case.runtime) for case in cases]
    _require(len(observed_cells) == len(set(observed_cells)), "two cases share the same factor combination")
    _require(set(observed_cells) == expected_cells, "cases do not cover the full 2x3 factor grid")
    _require(len(cases) == len(expected_cells), f"expected {len(expected_cells)} cases, found {len(cases)}")

    by_id = {case.id: case for case in cases}
    baseline_id = next(case.id for case in cases if (case.network_policy, case.runtime) == ("off", "none"))

    interactions_raw = raw.get("interactions") or []
    interactions: list[Interaction] = []
    seen_runtimes: set[str] = set()
    for entry in interactions_raw:
        cells = entry.get("cells") or {}
        inter = Interaction(
            id=str(entry["id"]),
            multiplicative_id=str(entry.get("multiplicative_id", "")),
            log_contrast_id=str(entry.get("log_contrast_id", "")),
            runtime=str(entry["runtime"]),
            combined=str(cells.get("combined", "")),
            network_policy_only=str(cells.get("network_policy_only", "")),
            runtime_only=str(cells.get("runtime_only", "")),
            baseline=str(cells.get("baseline", "")),
        )
        _require(inter.runtime in rt_levels and inter.runtime != "none", f"interaction {inter.id!r} has invalid runtime")
        _require(inter.runtime not in seen_runtimes, f"duplicate interaction for runtime {inter.runtime!r}")
        seen_runtimes.add(inter.runtime)
        _require(inter.id == f"I_{inter.runtime}", f"interaction id must be I_{inter.runtime}, got {inter.id!r}")
        _require(inter.multiplicative_id == f"R_{inter.runtime}", f"multiplicative id must be R_{inter.runtime}")
        _require(inter.log_contrast_id == f"theta_{inter.runtime}", f"log contrast id must be theta_{inter.runtime}")
        _require(inter.network_policy_only == "np", f"interaction {inter.id!r}: network_policy_only must be the np cell")
        _require(inter.combined in by_id and inter.runtime_only in by_id and inter.baseline in by_id, f"interaction {inter.id!r} references unknown cells")

        combined = by_id[inter.combined]
        rt_only = by_id[inter.runtime_only]
        base = by_id[inter.baseline]
        np_only = by_id[inter.network_policy_only]
        _require((combined.network_policy, combined.runtime) == ("on", inter.runtime), f"interaction {inter.id!r}: combined cell mismatch")
        _require((np_only.network_policy, np_only.runtime) == ("on", "none"), f"interaction {inter.id!r}: network_policy_only cell must be np x none")
        _require((rt_only.network_policy, rt_only.runtime) == ("off", inter.runtime), f"interaction {inter.id!r}: runtime_only cell mismatch")
        _require((base.network_policy, base.runtime) == ("off", "none"), f"interaction {inter.id!r}: baseline cell must be off x none")
        _require(inter.baseline == baseline_id, f"interaction {inter.id!r}: baseline cell must be {baseline_id!r}")
        interactions.append(inter)

    _require(len(interactions) == 2, f"expected 2 interactions, found {len(interactions)}")

    contrasts_raw = raw.get("secondary_contrasts") or []
    secondary: list[Contrast] = []
    seen_contrast_ids: set[str] = set()
    for entry in contrasts_raw:
        contrast = Contrast(id=str(entry["id"]), contrast=str(entry["contrast"]))
        _require(contrast.id not in seen_contrast_ids, f"duplicate secondary contrast id: {contrast.id!r}")
        seen_contrast_ids.add(contrast.id)
        secondary.append(contrast)
    _require(len(secondary) == 7, f"expected 7 secondary contrasts, found {len(secondary)}")

    sweep = raw.get("event_rate_sweep") or {}
    sweep_cases = tuple(str(c) for c in sweep.get("cases") or ())
    _require(sweep_cases == ("np-falco", "np-tetragon"), f"event_rate_sweep.cases must be the two stacked runtime cases, got {sweep_cases}")
    for case_id in sweep_cases:
        _require(case_id in by_id, f"event_rate_sweep references unknown case {case_id!r}")
        case = by_id[case_id]
        _require(case.network_policy == "on" and case.runtime in ("falco", "tetragon"), f"sweep case {case_id!r} must be NetworkPolicy on + runtime tool")
    sweep_rates = tuple(int(r) for r in sweep.get("event_rates_exec_per_s") or ())
    _require(10 in sweep_rates, "event_rate_sweep must include the reference rate 10 exec/s")
    _require(list(sweep_rates) == sorted(sweep_rates), "event_rate_sweep rates must be ascending")

    return Design(
        matrix_id=matrix_id,
        title=str(raw.get("title", "")),
        status=str(raw.get("status", "")),
        network_policy_levels=np_levels,
        runtime_levels=rt_levels,
        cases=tuple(cases),
        interactions=tuple(interactions),
        secondary_contrasts=tuple(secondary),
        sweep_cases=sweep_cases,
        sweep_rates=sweep_rates,
        raw=raw,
    )
