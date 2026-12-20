#!/usr/bin/env python3
"""Preregistered analysis entry point (prereg §3.11; protocol §12.2).

Reads processed ``windows.csv`` (valid + non-valid rows; only ``gate_status ==
valid`` rows enter the analysis), computes the multiplicative interaction
estimands ``R_falco`` / ``R_tetragon`` (primary on the ``inter`` topology,
secondary on ``intra``), the interpretive additive interactions, and the seven
secondary contrasts, and writes ``estimates.json`` and ``estimates.md``.

The statistical core lives in ``bench/stats.py``; this file is a thin CLI.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bench.analysis import analyze_windows_csv  # noqa: E402
from bench.matrix import load_design  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compute preregistered interaction estimates from windows.csv")
    parser.add_argument("--windows", default="data/processed/windows.csv", help="processed windows.csv")
    parser.add_argument("--out", default="data/processed/analysis", help="output directory")
    parser.add_argument("--matrix", default=None, help="path to experiments/matrix.yaml")
    parser.add_argument("--alpha", type=float, default=0.05)
    parser.add_argument("--sesoi", type=float, default=1.05)
    parser.add_argument("--n-boot", type=int, default=10_000)
    parser.add_argument("--n-perm", type=int, default=10_000)
    parser.add_argument("--seed", type=int, default=20261220)
    args = parser.parse_args(argv)

    design = load_design(args.matrix)
    json_path, md_path = analyze_windows_csv(
        args.windows,
        args.out,
        design=design,
        alpha=args.alpha,
        sesoi=args.sesoi,
        n_boot=args.n_boot,
        n_perm=args.n_perm,
        seed=args.seed,
    )
    print(f"estimates written to {json_path}")
    print(f"markdown written to {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
