"""Seeded block plans and randomization (protocol §8).

Design rules implemented here:

* A main block contains the six cases in a seeded Fisher-Yates permutation.
* The per-block case seed is derived deterministically from the master seed.
* Window order is fixed per block, identical for every case in the block.
* Confirmatory blocks: ``N`` must be even; exactly ``N/2`` blocks are
  ``inter-first`` and ``N/2`` are ``intra-first``, assigned by a seeded
  random permutation of block indices.
* Pilot blocks: alternating order with a seeded coin flip for the first.
* Sweep blocks: the two sweep cases x K rates in a seeded permutation.
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from typing import Iterable, Sequence

from .matrix import Design

WINDOW_INTER_FIRST = "inter-first"
WINDOW_INTRA_FIRST = "intra-first"


class DesignError(ValueError):
    """Raised for invalid block-planning requests."""


def derive_seed(master_seed: str, purpose: str, index: int) -> int:
    """Deterministic 63-bit seed from (master_seed, purpose, index)."""
    payload = f"{master_seed}:{purpose}:{index}".encode("utf-8")
    digest = hashlib.sha256(payload).digest()
    return int.from_bytes(digest[:8], "big") & ((1 << 63) - 1)


def seeded_permutation(items: Sequence[str], seed: int) -> list[str]:
    """Fisher-Yates shuffle using an isolated ``random.Random(seed)``."""
    deck = list(items)
    rng = random.Random(seed)
    rng.shuffle(deck)  # documented Fisher-Yates (inside-out) in CPython
    return deck


def confirmatory_window_orders(block_indices: Sequence[int], order_seed: int) -> dict[int, str]:
    """Return the block-level window order for a confirmatory batch.

    ``len(block_indices)`` must be even: N/2 inter-first, N/2 intra-first.
    """
    indices = list(block_indices)
    if len(indices) % 2 != 0:
        raise DesignError("confirmatory block count N must be even (protocol §8.2)")
    if len(set(indices)) != len(indices):
        raise DesignError("block indices must be unique")
    rng = random.Random(order_seed)
    shuffled = list(indices)
    rng.shuffle(shuffled)
    half = len(shuffled) // 2
    orders: dict[int, str] = {}
    for i, index in enumerate(shuffled):
        orders[index] = WINDOW_INTER_FIRST if i < half else WINDOW_INTRA_FIRST
    return orders


def pilot_window_orders(block_indices: Sequence[int], coin_seed: int) -> dict[int, str]:
    """Alternate window order across pilot blocks after a seeded coin flip."""
    indices = sorted(block_indices)
    if not indices:
        return {}
    start = WINDOW_INTER_FIRST if random.Random(coin_seed).random() < 0.5 else WINDOW_INTRA_FIRST
    other = WINDOW_INTRA_FIRST if start == WINDOW_INTER_FIRST else WINDOW_INTER_FIRST
    return {index: (start if position % 2 == 0 else other) for position, index in enumerate(indices)}


def block_id(block_index: int) -> str:
    if block_index < 1:
        raise DesignError("block index must be >= 1")
    return f"block-{block_index:03d}"


def run_id_for(block_index: int, run_index: int, case_id: str, rate: int | None = None) -> str:
    base = f"b{block_index:03d}-r{run_index:02d}-{case_id}"
    return f"{base}-r{rate}" if rate is not None else base


@dataclass(frozen=True)
class PlannedRun:
    run_index: int
    run_id: str
    case_id: str
    run_dir: str
    rate_exec_per_s: int | None = None

    def to_dict(self) -> dict:
        data = {
            "run_index": self.run_index,
            "run_id": self.run_id,
            "case_id": self.case_id,
            "run_dir": self.run_dir,
        }
        if self.rate_exec_per_s is not None:
            data["rate_exec_per_s"] = self.rate_exec_per_s
        return data


def _planned_run(block_index: int, run_index: int, case_id: str, rate: int | None = None) -> PlannedRun:
    suffix = f"-r{rate}" if rate is not None else ""
    return PlannedRun(
        run_index=run_index,
        run_id=run_id_for(block_index, run_index, case_id, rate),
        case_id=case_id,
        run_dir=f"run-{run_index:02d}-{case_id}{suffix}",
        rate_exec_per_s=rate,
    )


def plan_main_block(
    design: Design,
    *,
    block_index: int,
    master_seed: str,
    window_order: str,
    kind: str = "pilot",
    orchestrator_version: str = "",
    git_commit: str = "",
    started_at_ns: int | None = None,
) -> dict:
    """Build the ``block.json`` document for one main six-case block."""
    if window_order not in (WINDOW_INTER_FIRST, WINDOW_INTRA_FIRST):
        raise DesignError(f"window_order must be {WINDOW_INTER_FIRST!r} or {WINDOW_INTRA_FIRST!r}")
    if kind not in ("pilot", "confirmatory"):
        raise DesignError("kind must be 'pilot' or 'confirmatory'")

    case_seed = derive_seed(master_seed, "case_order", block_index)
    order_seed = derive_seed(master_seed, "window_order", block_index)
    case_order = seeded_permutation(design.case_ids, case_seed)
    runs = [_planned_run(block_index, position, case_id) for position, case_id in enumerate(case_order, start=1)]

    return {
        "block_id": block_id(block_index),
        "block_index": block_index,
        "kind": kind,
        "matrix_id": design.matrix_id,
        "case_order": case_order,
        "window_order": window_order,
        "case_seed": case_seed,
        "order_seed": order_seed,
        "master_seed": master_seed,
        "orchestrator_version": orchestrator_version,
        "git_commit": git_commit,
        "started_at_ns": started_at_ns,
        "runs": [run.to_dict() for run in runs],
    }


def plan_sweep_block(
    design: Design,
    *,
    block_index: int,
    master_seed: str,
    orchestrator_version: str = "",
    git_commit: str = "",
    started_at_ns: int | None = None,
) -> dict:
    """Build the ``block.json`` document for one RQ4 sweep block.

    A sweep block contains ``len(sweep_cases) * len(sweep_rates)`` runs in a
    seeded permutation. Only the ``inter`` window executes (protocol §4.3).
    """
    slots: list[tuple[str, int]] = [(case_id, rate) for case_id in design.sweep_cases for rate in design.sweep_rates]
    order_seed = derive_seed(master_seed, "sweep_order", block_index)
    rng = random.Random(order_seed)
    rng.shuffle(slots)
    runs = [
        _planned_run(block_index, position, case_id, rate=rate)
        for position, (case_id, rate) in enumerate(slots, start=1)
    ]
    return {
        "block_id": block_id(block_index),
        "block_index": block_index,
        "kind": "sweep",
        "matrix_id": design.matrix_id,
        "case_order": [case_id for case_id, _ in slots],
        "rates_exec_per_s": [rate for _, rate in slots],
        "window_order": "inter-only",
        "case_seed": order_seed,
        "order_seed": order_seed,
        "master_seed": master_seed,
        "orchestrator_version": orchestrator_version,
        "git_commit": git_commit,
        "started_at_ns": started_at_ns,
        "runs": [run.to_dict() for run in runs],
    }


def assign_window_orders(
    block_indices: Iterable[int],
    *,
    kind: str,
    master_seed: str,
) -> dict[int, str]:
    """Window order per block index for a batch of pilot or confirmatory blocks."""
    indices = list(block_indices)
    if kind == "confirmatory":
        return confirmatory_window_orders(indices, derive_seed(master_seed, "window_order_batch", len(indices)))
    if kind == "pilot":
        return pilot_window_orders(indices, derive_seed(master_seed, "window_order_coin", 0))
    raise DesignError("kind must be 'pilot' or 'confirmatory'")
