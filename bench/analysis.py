"""Analysis driver: valid windows -> preregistered estimates.

Input is the processed ``windows.csv`` draft schema (protocol §12.2). Only
rows whose ``gate_status`` is ``valid`` enter the analysis; invalid attempts
are counted and reported, never treated as outliers (protocol §14.2).

Outputs ``estimates.json`` and a human-readable ``estimates.md``.
"""

from __future__ import annotations

import csv
import math
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .matrix import Design, load_design
from .stats import (
    DEFAULT_ALPHA,
    DEFAULT_N_BOOT,
    DEFAULT_N_PERM,
    DEFAULT_SESOI,
    BlockObservation,
    contrast_analysis,
    holm_adjust,
    interaction_analysis,
)

TOPOLOGIES = ("inter", "intra")
_TOPOLOGY_ALIASES = {
    "inter": "inter",
    "inter-node": "inter",
    "inter_node": "inter",
    "intra": "intra",
    "intra-node": "intra",
    "intra_node": "intra",
}
_TOPOLOGY_SEED_OFFSET = {"inter": 0, "intra": 50_000}
REQUIRED_COLUMNS = ("block_index", "case_id", "window_id", "gate_status", "latency_p95_ms")


class AnalysisError(ValueError):
    """Raised for malformed processed input."""


def load_windows(path: str | Path) -> list[dict[str, str]]:
    with Path(path).open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise AnalysisError(f"{path}: empty CSV or missing header")
        missing = [column for column in REQUIRED_COLUMNS if column not in reader.fieldnames]
        if missing:
            raise AnalysisError(f"{path}: missing required columns: {', '.join(missing)}")
        return [dict(row) for row in reader]


def _topology_of(row: Mapping[str, str]) -> str:
    raw = (row.get("topology") or row.get("window_id") or "").strip()
    normalized = _TOPOLOGY_ALIASES.get(raw.lower())
    if normalized is None:
        raise AnalysisError(f"unrecognized topology/window_id: {raw!r}")
    return normalized


def _collect_blocks(
    rows: Iterable[Mapping[str, str]], design: Design
) -> tuple[dict[str, list[BlockObservation]], int, int]:
    cells: dict[str, dict[int, dict[str, float]]] = {topology: {} for topology in TOPOLOGIES}
    valid_rows = 0
    ignored_rows = 0
    for row in rows:
        status = (row.get("gate_status") or "").strip().lower()
        if status != "valid":
            ignored_rows += 1
            continue
        case_id = (row.get("case_id") or "").strip()
        if case_id not in design.case_ids:
            raise AnalysisError(f"unknown case_id in windows.csv: {case_id!r}")
        raw_block = (row.get("block_index") or "").strip()
        try:
            block_index = int(raw_block)
        except ValueError as exc:
            raise AnalysisError(f"block_index must be an integer, got {raw_block!r}") from exc
        if block_index < 1:
            raise AnalysisError(f"block_index must be >= 1, got {block_index}")
        topology = _topology_of(row)
        raw_value = (row.get("latency_p95_ms") or "").strip()
        try:
            value = float(raw_value)
        except ValueError as exc:
            raise AnalysisError(
                f"valid row has non-numeric latency_p95_ms={raw_value!r} (block {block_index}, case {case_id})"
            ) from exc
        if not math.isfinite(value) or value <= 0.0:
            raise AnalysisError(
                f"valid row has non-positive latency_p95_ms={value!r} (block {block_index}, case {case_id})"
            )
        block_cells = cells[topology].setdefault(block_index, {})
        if case_id in block_cells:
            raise AnalysisError(
                f"duplicate valid row for topology={topology}, block={block_index}, case={case_id}"
            )
        block_cells[case_id] = value
        valid_rows += 1

    observations: dict[str, list[BlockObservation]] = {}
    for topology in TOPOLOGIES:
        observations[topology] = [
            BlockObservation(block_id=f"block-{index:03d}", cells=dict(cells[topology][index]))
            for index in sorted(cells[topology])
        ]
    return observations, valid_rows, ignored_rows


def analyze_rows(
    rows: Sequence[Mapping[str, str]],
    design: Design | None = None,
    *,
    alpha: float = DEFAULT_ALPHA,
    sesoi: float = DEFAULT_SESOI,
    n_boot: int = DEFAULT_N_BOOT,
    n_perm: int = DEFAULT_N_PERM,
    seed: int = 20261220,
) -> dict[str, Any]:
    design = design or load_design()
    observations, valid_rows, ignored_rows = _collect_blocks(rows, design)

    report: dict[str, Any] = {
        "matrix_id": design.matrix_id,
        "generated_by": "bench.analysis",
        "settings": {
            "alpha": alpha,
            "sesoi": sesoi,
            "n_boot": n_boot,
            "n_perm": n_perm,
            "seed": seed,
        },
        "n_valid_rows": valid_rows,
        "n_non_valid_rows_ignored": ignored_rows,
        "blocks": sorted({block.block_id for obs in observations.values() for block in obs}),
    }

    topologies_report: dict[str, dict[str, Any]] = {}
    for topology in TOPOLOGIES:
        topo_seed = seed + _TOPOLOGY_SEED_OFFSET[topology]
        blocks = observations[topology]
        interactions: dict[str, Any] = {}
        raw_p: dict[str, float] = {}
        for index, interaction in enumerate(design.interactions):
            result = interaction_analysis(
                blocks,
                interaction,
                outcome=topology,
                alpha=alpha,
                sesoi=sesoi,
                n_boot=n_boot,
                n_perm=n_perm,
                seed=topo_seed + index * 101,
            )
            if "randomization_p" in result:
                raw_p[interaction.id] = float(result["randomization_p"])
            interactions[interaction.id] = result
        adjusted = holm_adjust(raw_p) if raw_p else {}
        for interaction_id, adjusted_p in adjusted.items():
            interactions[interaction_id]["p_holm"] = adjusted_p

        secondary: dict[str, Any] = {}
        raw_secondary_p: dict[str, float] = {}
        for index, contrast in enumerate(design.secondary_contrasts):
            result = contrast_analysis(
                blocks,
                contrast,
                outcome=topology,
                alpha=alpha,
                n_boot=n_boot,
                n_perm=n_perm,
                seed=topo_seed + 2000 + index * 31,
            )
            if "randomization_p" in result:
                raw_secondary_p[contrast.id] = float(result["randomization_p"])
            secondary[contrast.id] = result
        adjusted_secondary = holm_adjust(raw_secondary_p) if raw_secondary_p else {}
        for contrast_id, adjusted_p in adjusted_secondary.items():
            secondary[contrast_id]["p_holm"] = adjusted_p

        topologies_report[topology] = {
            "topology": topology,
            "interactions": interactions,
            "secondary_contrasts": secondary,
            "n_blocks": len(blocks),
        }

    report["primary"] = {
        "outcome": "http_p95_latency_ms",
        "window_id": "inter",
        "topology": "inter",
        **topologies_report["inter"],
    }
    report["secondary_topology"] = {
        "outcome": "intra_http_p95_latency_ms",
        "window_id": "intra",
        "topology": "intra",
        **topologies_report["intra"],
    }
    report["secondary_contrasts"] = {
        topology: topologies_report[topology]["secondary_contrasts"] for topology in TOPOLOGIES
    }
    return report


def _fmt(value: Any, digits: int = 4) -> str:
    if value is None:
        return "—"
    if isinstance(value, (int,)):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return "—"
        return f"{value:.{digits}f}"
    return str(value)


def render_markdown(report: Mapping[str, Any]) -> str:
    settings = report["settings"]
    lines: list[str] = []
    lines.append("# Estimates")
    lines.append("")
    lines.append(f"- Matrix: `{report['matrix_id']}`")
    lines.append(
        f"- Settings: alpha={settings['alpha']}, SESOI S={settings['sesoi']}, "
        f"bootstrap resamples={settings['n_boot']}, randomization draws={settings['n_perm']}, seed={settings['seed']}"
    )
    lines.append(
        f"- Valid window rows: {report['n_valid_rows']}; non-valid rows ignored: {report['n_non_valid_rows_ignored']}; "
        f"complete blocks: {len(report['blocks'])}"
    )
    lines.append("")
    lines.append(
        "> No results exist until this report is produced from real, valid confirmatory data. "
        "`additive_ms` is interpretive only; inference is on `R` / `theta`."
    )

    sections = [
        ("Primary outcome — inter-node HTTP p95", report["primary"]),
        ("Secondary topology — intra-node HTTP p95", report["secondary_topology"]),
    ]
    for title, section in sections:
        lines.append("")
        lines.append(f"## {title}")
        lines.append("")
        lines.append(f"Complete blocks: {section['n_blocks']}")
        lines.append("")
        lines.append("| Interaction | theta | R | 95% CI (R) | p (randomization) | p (Holm) | Decision |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for interaction_id, result in section["interactions"].items():
            theta = result.get("theta", {}).get("estimate")
            r = result.get("R", {})
            ci = f"[{_fmt(r.get('ci_low'))}, {_fmt(r.get('ci_high'))}]" if "ci_low" in r else "—"
            lines.append(
                "| `{id}` | {theta} | {r} | {ci} | {p} | {ph} | {decision} |".format(
                    id=interaction_id,
                    theta=_fmt(theta),
                    r=_fmt(r.get("estimate")),
                    ci=ci,
                    p=_fmt(result.get("randomization_p")),
                    ph=_fmt(result.get("p_holm")),
                    decision=result.get("decision", "—"),
                )
            )
        lines.append("")
        lines.append("Additive interaction (ms, interpretive only):")
        lines.append("")
        lines.append("| Interaction | I (ms) | 95% CI |")
        lines.append("| --- | --- | --- |")
        for interaction_id, result in section["interactions"].items():
            additive = result.get("additive_ms")
            if additive:
                lines.append(
                    f"| `{interaction_id}` | {_fmt(additive.get('estimate'))} | "
                    f"[{_fmt(additive.get('ci_low'))}, {_fmt(additive.get('ci_high'))}] |"
                )
            else:
                lines.append(f"| `{interaction_id}` | — | — |")
        lines.append("")
        lines.append("Secondary contrasts (Holm within family):")
        lines.append("")
        lines.append("| Contrast | Estimate (ms) | 95% CI | p (randomization) | p (Holm) |")
        lines.append("| --- | --- | --- | --- | --- |")
        for contrast_id, result in section["secondary_contrasts"].items():
            if "ci_low" in result:
                ci = f"[{_fmt(result.get('ci_low'))}, {_fmt(result.get('ci_high'))}]"
            else:
                ci = "—"
            lines.append(
                f"| `{contrast_id}` | {_fmt(result.get('estimate'))} | {ci} | "
                f"{_fmt(result.get('randomization_p'))} | {_fmt(result.get('p_holm'))} |"
            )
    lines.append("")
    return "\n".join(lines)


def analyze_windows_csv(
    csv_path: str | Path,
    out_dir: str | Path,
    *,
    design: Design | None = None,
    alpha: float = DEFAULT_ALPHA,
    sesoi: float = DEFAULT_SESOI,
    n_boot: int = DEFAULT_N_BOOT,
    n_perm: int = DEFAULT_N_PERM,
    seed: int = 20261220,
) -> tuple[Path, Path]:
    design = design or load_design()
    rows = load_windows(csv_path)
    report = analyze_rows(rows, design, alpha=alpha, sesoi=sesoi, n_boot=n_boot, n_perm=n_perm, seed=seed)
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    import json

    json_path = output / "estimates.json"
    md_path = output / "estimates.md"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return json_path, md_path
