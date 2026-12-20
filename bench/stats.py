"""Estimands and inference for the 2x3 design (prereg §§3.3, 3.11).

Everything in this module is deterministic given its seeds and uses only the
Python standard library, so the reference implementation can run anywhere.

Primary inferential estimand (per tool, per outcome topology)::

    theta_b = ln Y(combined,b) - ln Y(np_only,b) - ln Y(runtime_only,b) + ln Y(base,b)
    R       = exp(mean_b theta_b)

``theta`` is computed per block first and averaged on the log scale. Raw
``Y`` values are never pooled across blocks before taking the ratio.

Inference: 95% BCa block-bootstrap CI (seeded), two-sided within-block
randomization test implemented as the structure-preserving label swap that
flips the sign of ``theta_b`` (seeded sign-flip Monte Carlo), Holm correction
across the two primary interaction tests, and the preregistered decision
rule against the SESOI interval ``[1/S, S]``.
"""

from __future__ import annotations

import math
import random
import re
from dataclasses import dataclass
from statistics import NormalDist, fmean
from typing import Iterable, Mapping, Sequence

from .matrix import Contrast, Design, Interaction

DEFAULT_N_BOOT = 10_000
DEFAULT_N_PERM = 10_000
DEFAULT_ALPHA = 0.05
DEFAULT_SESOI = 1.05

DECISION_SUPER = "super-additive"
DECISION_SUB = "sub-additive"
DECISION_EQUIVALENCE = "no interaction beyond SESOI (equivalence)"
DECISION_INCONCLUSIVE = "inconclusive"


class StatsError(ValueError):
    """Raised for invalid statistical input."""


# --------------------------------------------------------------------------
# basic helpers
# --------------------------------------------------------------------------
def mean(values: Sequence[float]) -> float:
    if not values:
        raise StatsError("mean of empty sequence")
    return fmean(values)


def quantile(sorted_values: Sequence[float], q: float) -> float:
    """Linear-interpolation quantile (numpy ``linear`` convention), q in [0, 1]."""
    if not sorted_values:
        raise StatsError("quantile of empty sequence")
    if not 0.0 <= q <= 1.0:
        raise StatsError(f"quantile q must be in [0, 1], got {q!r}")
    n = len(sorted_values)
    if n == 1:
        return float(sorted_values[0])
    position = q * (n - 1)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(sorted_values[int(position)])
    fraction = position - lower
    return float(sorted_values[lower]) * (1.0 - fraction) + float(sorted_values[upper]) * fraction


def percentile(values: Iterable[float], pct: float) -> float:
    """Percentile (0-100) with linear interpolation."""
    ordered = sorted(float(v) for v in values)
    if not ordered:
        raise StatsError("percentile of empty sequence")
    return quantile(ordered, pct / 100.0)


def _clamp_probability(p: float) -> float:
    return min(max(p, 1e-12), 1.0 - 1e-12)


# --------------------------------------------------------------------------
# bootstrap and randomization test
# --------------------------------------------------------------------------
def _bootstrap_means(values: Sequence[float], *, n_boot: int, seed: int) -> list[float]:
    n = len(values)
    rng = random.Random(seed)
    bounds = range(n)
    return [fmean(values[rng.randrange(n)] for _ in bounds) for _ in range(n_boot)]


def bca_mean_interval(
    values: Sequence[float],
    *,
    n_boot: int = DEFAULT_N_BOOT,
    seed: int = 0,
    alpha: float = DEFAULT_ALPHA,
) -> tuple[float, float]:
    """Bias-corrected and accelerated (BCa) bootstrap interval for the mean."""
    data = [float(v) for v in values]
    n = len(data)
    if n < 2:
        raise StatsError("BCa interval requires at least 2 blocks")
    if n_boot < 1:
        raise StatsError("n_boot must be >= 1")
    observed = fmean(data)
    boot_means = sorted(_bootstrap_means(data, n_boot=n_boot, seed=seed))

    below = sum(1 for b in boot_means if b < observed)
    equal = sum(1 for b in boot_means if b == observed)
    prop = _clamp_probability((below + 0.5 * equal) / len(boot_means))
    normal = NormalDist()
    z0 = normal.inv_cdf(prop)

    # jackknife acceleration
    grand = fmean(data)
    jack = [(sum(data) - value) / (n - 1) for value in data]
    jack_mean = fmean(jack)
    numerator = sum((jack_mean - j) ** 3 for j in jack)
    denominator = 6.0 * (sum((jack_mean - j) ** 2 for j in jack) ** 1.5)
    acceleration = numerator / denominator if denominator > 0 else 0.0

    def adjust(z: float) -> float:
        shifted = z0 + z
        denom = 1.0 - acceleration * shifted
        if denom <= 0:
            return 0.0 if shifted < 0 else 1.0
        return normal.cdf(z0 + shifted / denom)

    z_low = normal.inv_cdf(alpha / 2.0)
    z_high = normal.inv_cdf(1.0 - alpha / 2.0)
    p_low = min(max(adjust(z_low), 0.0), 1.0)
    p_high = min(max(adjust(z_high), 0.0), 1.0)
    low = quantile(boot_means, p_low)
    high = quantile(boot_means, p_high)
    if low > high:  # numerical guard; should not happen
        low, high = high, low
    return low, high


def randomization_signflip_pvalue(
    values: Sequence[float],
    *,
    n_perm: int = DEFAULT_N_PERM,
    seed: int = 0,
) -> float:
    """Two-sided Monte Carlo sign-flip randomization test for a mean.

    The structure-preserving within-block re-labeling of the 2x2 sub-design
    (swapping the runtime labels inside both NetworkPolicy strata, or the
    NetworkPolicy labels inside both runtime strata) flips the sign of
    ``theta_b`` while leaving main effects unchanged. The randomization
    distribution is therefore the distribution of ``mean(s_b * theta_b)``
    with independent uniform signs ``s_b`` in {-1, +1}.
    """
    data = [float(v) for v in values]
    if not data:
        raise StatsError("randomization test requires at least one block")
    observed = abs(fmean(data))
    rng = random.Random(seed)
    extreme = 0
    tolerance = 1e-12 * max(1.0, observed)
    for _ in range(n_perm):
        permuted = fmean(v if rng.random() < 0.5 else -v for v in data)
        if abs(permuted) >= observed - tolerance:
            extreme += 1
    return (extreme + 1) / (n_perm + 1)


def holm_adjust(pvalues: Mapping[str, float]) -> dict[str, float]:
    """Holm step-down adjusted p-values (family-wise error control)."""
    items = sorted(pvalues.items(), key=lambda kv: kv[1])
    m = len(items)
    adjusted: dict[str, float] = {}
    running = 0.0
    for rank, (key, p) in enumerate(items):
        candidate = min(1.0, (m - rank) * float(p))
        running = max(running, candidate)
        adjusted[key] = running
    return {key: adjusted[key] for key in pvalues}


def decision_for_ratio(ci_low: float, ci_high: float, sesoi: float = DEFAULT_SESOI) -> str:
    """Preregistered decision rule applied to the 95% CI of R = exp(mean theta)."""
    if ci_low > 1.0:
        return DECISION_SUPER
    if ci_high < 1.0:
        return DECISION_SUB
    if ci_low >= 1.0 / sesoi and ci_high <= sesoi:
        return DECISION_EQUIVALENCE
    return DECISION_INCONCLUSIVE


# --------------------------------------------------------------------------
# interaction estimands
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class BlockObservation:
    """One block: case_id -> outcome value for a single topology."""

    block_id: str
    cells: Mapping[str, float]


def _require_positive(value: float, label: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0.0:
        raise StatsError(f"{label} must be a finite positive number, got {value!r}")
    return number


def log_interaction_contrast(cells: Mapping[str, float], interaction: Interaction) -> float:
    """theta_b = ln Y(combined) - ln Y(np_only) - ln Y(runtime_only) + ln Y(base)."""
    needed = {
        "combined": interaction.combined,
        "network_policy_only": interaction.network_policy_only,
        "runtime_only": interaction.runtime_only,
        "baseline": interaction.baseline,
    }
    for role, case_id in needed.items():
        if case_id not in cells:
            raise StatsError(f"missing cell {case_id!r} ({role})")
    values = {role: _require_positive(cells[case_id], f"Y({case_id})") for role, case_id in needed.items()}
    return (
        math.log(values["combined"])
        - math.log(values["network_policy_only"])
        - math.log(values["runtime_only"])
        + math.log(values["baseline"])
    )


def additive_interaction_contrast(cells: Mapping[str, float], interaction: Interaction) -> float:
    """I_b = Y(combined) - Y(np_only) - Y(runtime_only) + Y(base), in ms."""
    needed = [interaction.combined, interaction.network_policy_only, interaction.runtime_only, interaction.baseline]
    for case_id in needed:
        if case_id not in cells:
            raise StatsError(f"missing cell {case_id!r}")
    combined, np_only, runtime_only, baseline = (float(cells[c]) for c in needed)
    return combined - np_only - runtime_only + baseline


def ratio_of_ratios(cells: Mapping[str, float], interaction: Interaction) -> float:
    """Single-block ratio of ratios exp(theta_b) = (Y_comb * Y_base) / (Y_np * Y_rt)."""
    combined = _require_positive(cells[interaction.combined], "combined")
    np_only = _require_positive(cells[interaction.network_policy_only], "np_only")
    runtime_only = _require_positive(cells[interaction.runtime_only], "runtime_only")
    baseline = _require_positive(cells[interaction.baseline], "baseline")
    return (combined * baseline) / (np_only * runtime_only)


def interaction_analysis(
    blocks: Sequence[BlockObservation],
    interaction: Interaction,
    *,
    outcome: str,
    alpha: float = DEFAULT_ALPHA,
    sesoi: float = DEFAULT_SESOI,
    n_boot: int = DEFAULT_N_BOOT,
    n_perm: int = DEFAULT_N_PERM,
    seed: int = 0,
) -> dict:
    """Primary interaction analysis for one tool and one topology outcome."""
    theta_by_block: dict[str, float] = {}
    additive_by_block: dict[str, float] = {}
    missing: list[str] = []
    needed = [interaction.combined, interaction.network_policy_only, interaction.runtime_only, interaction.baseline]

    for block in blocks:
        if not all(case_id in block.cells for case_id in needed):
            missing.append(block.block_id)
            continue
        theta_by_block[block.block_id] = log_interaction_contrast(block.cells, interaction)
        additive_by_block[block.block_id] = additive_interaction_contrast(block.cells, interaction)

    theta_values = [theta_by_block[b] for b in theta_by_block]
    result: dict = {
        "interaction_id": interaction.id,
        "runtime": interaction.runtime,
        "outcome": outcome,
        "alpha": alpha,
        "sesoi": sesoi,
        "n_blocks": len(theta_values),
        "missing_blocks": missing,
        "theta_per_block": theta_by_block,
        "additive_per_block_ms": additive_by_block,
    }
    if not theta_values:
        result["status"] = "no-complete-blocks"
        return result

    result["status"] = "ok" if len(theta_values) >= 2 else "insufficient-blocks"
    theta_hat = fmean(theta_values)
    result["theta"] = {"estimate": theta_hat}
    result["R"] = {"estimate": math.exp(theta_hat)}

    if len(theta_values) >= 2:
        theta_low, theta_high = bca_mean_interval(theta_values, n_boot=n_boot, seed=seed + 1, alpha=alpha)
        result["theta"].update({"ci_low": theta_low, "ci_high": theta_high})
        result["R"].update(
            {"ci_low": math.exp(theta_low), "ci_high": math.exp(theta_high)}
        )
        result["decision"] = decision_for_ratio(math.exp(theta_low), math.exp(theta_high), sesoi)

        additive_values = [additive_by_block[b] for b in theta_by_block]
        add_low, add_high = bca_mean_interval(additive_values, n_boot=n_boot, seed=seed + 3, alpha=alpha)
        result["additive_ms"] = {
            "estimate": fmean(additive_values),
            "ci_low": add_low,
            "ci_high": add_high,
            "interpretive_only": True,
        }

    result["randomization_p"] = randomization_signflip_pvalue(theta_values, n_perm=n_perm, seed=seed + 2)
    return result


# --------------------------------------------------------------------------
# secondary linear contrasts (matrix.yaml secondary_contrasts)
# --------------------------------------------------------------------------
_TERM = re.compile(r"([+-]?)Y\(([^()\s]+)\)")


def parse_linear_contrast(expression: str) -> dict[str, float]:
    """Parse ``Y(case_a) - Y(case_b) + Y(case_c)`` into {case_id: coefficient}."""
    cleaned = expression.replace(" ", "")
    position = 0
    coefficients: dict[str, float] = {}
    while position < len(cleaned):
        match = _TERM.match(cleaned, position)
        if not match:
            raise StatsError(f"cannot parse contrast expression {expression!r} at position {position}")
        sign = -1.0 if match.group(1) == "-" else 1.0
        case_id = match.group(2)
        coefficients[case_id] = coefficients.get(case_id, 0.0) + sign
        position = match.end()
        if position < len(cleaned) and cleaned[position] not in "+-":
            raise StatsError(f"missing operator in contrast expression {expression!r} at position {position}")
    coefficients = {k: v for k, v in coefficients.items() if v != 0.0}
    if not coefficients:
        raise StatsError(f"empty contrast expression {expression!r}")
    return coefficients


def evaluate_linear_contrast(cells: Mapping[str, float], coefficients: Mapping[str, float]) -> float:
    total = 0.0
    for case_id, coefficient in coefficients.items():
        if case_id not in cells:
            raise StatsError(f"missing case {case_id!r}")
        total += coefficient * float(cells[case_id])
    return total


def contrast_analysis(
    blocks: Sequence[BlockObservation],
    contrast: Contrast,
    *,
    outcome: str,
    alpha: float = DEFAULT_ALPHA,
    n_boot: int = DEFAULT_N_BOOT,
    n_perm: int = DEFAULT_N_PERM,
    seed: int = 0,
) -> dict:
    """Mean contrast across blocks with BCa CI and randomization p-value."""
    coefficients = parse_linear_contrast(contrast.contrast)
    per_block: dict[str, float] = {}
    missing: list[str] = []
    for block in blocks:
        if not all(case_id in block.cells for case_id in coefficients):
            missing.append(block.block_id)
            continue
        per_block[block.block_id] = evaluate_linear_contrast(block.cells, coefficients)
    values = [per_block[b] for b in per_block]
    result: dict = {
        "contrast_id": contrast.id,
        "definition": contrast.contrast,
        "outcome": outcome,
        "n_blocks": len(values),
        "missing_blocks": missing,
        "per_block": per_block,
    }
    if not values:
        result["status"] = "no-complete-blocks"
        return result
    estimate = fmean(values)
    result["estimate"] = estimate
    result["randomization_p"] = randomization_signflip_pvalue(values, n_perm=n_perm, seed=seed + 2)
    if len(values) >= 2:
        low, high = bca_mean_interval(values, n_boot=n_boot, seed=seed + 1, alpha=alpha)
        result.update({"ci_low": low, "ci_high": high})
        result["status"] = "ok"
    else:
        result["status"] = "insufficient-blocks"
    return result


def contrast_seed(base_seed: int, topology: str, index: int) -> int:
    """Deterministic per-contrast seed derived from the analysis seed."""
    offset = 1000 if topology == "intra" else 0
    return base_seed + offset + index * 17
