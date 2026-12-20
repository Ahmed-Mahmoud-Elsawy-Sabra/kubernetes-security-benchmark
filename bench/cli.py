"""Command line interface behind ``scripts/run-experiment.sh`` (protocol §13.1).

Subcommands implemented in the P2.1 foundation (no cluster required):

    validate       validate experiments/matrix.yaml
    plan-block     print the seeded plan for one block (no cluster needed)
    status         summarize block/run state under data/
    analyze        compute preregistered estimates from processed windows.csv

Subcommands that need a live cluster and the P2.2 runner (``calibrate-qps``,
``parity-test``, ``run-block``, ``run-sweep-block``, ``run-pilot``,
``run-confirmatory``) are recognised and validated here but exit with code 3
until the cluster adapters are implemented.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .analysis import analyze_windows_csv
from .design import (
    DesignError,
    WINDOW_INTER_FIRST,
    WINDOW_INTRA_FIRST,
    assign_window_orders,
    plan_main_block,
    plan_sweep_block,
)
from .layout import data_root, read_json, write_json
from .matrix import MatrixError, REPO_ROOT, load_design
from .stats import DEFAULT_ALPHA, DEFAULT_N_BOOT, DEFAULT_N_PERM, DEFAULT_SESOI

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_NOT_AVAILABLE = 3


def _git_commit() -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def _manifest_master_seed(root: Path) -> str | None:
    manifest = root / "metadata" / "experiment-manifest.json"
    if manifest.is_file():
        try:
            payload = read_json(manifest)
            seed = payload.get("master_seed")
            return str(seed) if seed not in (None, "") else None
        except (OSError, ValueError):
            return None
    return None


def _emit(payload: object) -> None:
    json.dump(payload, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


def cmd_validate(args: argparse.Namespace) -> int:
    design = load_design(args.matrix)
    _emit(
        {
            "status": "ok",
            "matrix_id": design.matrix_id,
            "cases": list(design.case_ids),
            "runtime_cases": list(design.runtime_case_ids),
            "baseline_case": design.baseline_case_id,
            "interactions": [i.id for i in design.interactions],
            "secondary_contrasts": [c.id for c in design.secondary_contrasts],
            "sweep_cases": list(design.sweep_cases),
            "sweep_rates_exec_per_s": list(design.sweep_rates),
        }
    )
    return EXIT_OK


def cmd_plan_block(args: argparse.Namespace) -> int:
    design = load_design(args.matrix)
    root = data_root(Path(args.repo_root) if args.repo_root else None, args.data_dir)
    master_seed = args.master_seed or _manifest_master_seed(root) or _manifest_master_seed(REPO_ROOT / "data")
    if not master_seed and args.kind in ("pilot", "confirmatory"):
        print(
            "error: --master-seed is required when data/metadata/experiment-manifest.json does not exist",
            file=sys.stderr,
        )
        return EXIT_USAGE

    commit = args.git_commit if args.git_commit is not None else _git_commit()

    if args.kind == "sweep":
        plan = plan_sweep_block(
            design,
            block_index=args.index,
            master_seed=master_seed or "0",
            orchestrator_version=__version__,
            git_commit=commit,
        )
    else:
        if args.window_order:
            window_order = args.window_order
        else:
            if not args.blocks:
                print(
                    "error: pass --blocks <N> (batch size) or --window-order to plan a main block",
                    file=sys.stderr,
                )
                return EXIT_USAGE
            orders = assign_window_orders(range(1, args.blocks + 1), kind=args.kind, master_seed=master_seed)
            if args.index > args.blocks:
                print(f"error: --index {args.index} is outside --blocks {args.blocks}", file=sys.stderr)
                return EXIT_USAGE
            window_order = orders[args.index]
        plan = plan_main_block(
            design,
            block_index=args.index,
            master_seed=master_seed,
            window_order=window_order,
            kind=args.kind,
            orchestrator_version=__version__,
            git_commit=commit,
        )

    if args.out:
        try:
            write_json(Path(args.out), plan, overwrite=args.force)
        except FileExistsError as exc:
            print(f"error: {exc} (pass --force to overwrite)", file=sys.stderr)
            return EXIT_USAGE
        print(f"plan written to {args.out}", file=sys.stderr)
    _emit(plan)
    return EXIT_OK


def cmd_status(args: argparse.Namespace) -> int:
    root = data_root(Path(args.repo_root) if args.repo_root else None, args.data_dir)
    raw = root / "raw"
    blocks: list[dict] = []
    for family, label in (("blocks", "main"), ("sweep", "sweep")):
        family_dir = raw / family
        if not family_dir.is_dir():
            continue
        for block_path in sorted(p for p in family_dir.iterdir() if p.is_dir()):
            block_file = block_path / "block.json"
            if not block_file.is_file():
                blocks.append({"family": label, "path": str(block_path), "block": None, "runs": []})
                continue
            block = read_json(block_file)
            runs: list[dict] = []
            for planned in block.get("runs", []):
                run_path = block_path / planned.get("run_dir", "")
                run_file = run_path / "run.json"
                if run_file.is_file():
                    record = read_json(run_file)
                    status = record.get("status", "unknown")
                    failed = record.get("failed_gates", [])
                else:
                    status = "pending"
                    failed = []
                runs.append(
                    {
                        "run_index": planned.get("run_index"),
                        "run_id": planned.get("run_id"),
                        "case_id": planned.get("case_id"),
                        "status": status,
                        "failed_gates": failed,
                    }
                )
            blocks.append(
                {
                    "family": label,
                    "block_id": block.get("block_id"),
                    "block_index": block.get("block_index"),
                    "kind": block.get("kind"),
                    "window_order": block.get("window_order"),
                    "runs": runs,
                }
            )

    payload = {
        "data_root": str(root),
        "blocks": blocks,
        "summary": {
            "blocks": len(blocks),
            "runs_total": sum(len(b["runs"]) for b in blocks),
            "runs_valid": sum(1 for b in blocks for r in b["runs"] if r["status"] == "valid"),
            "runs_invalid": sum(1 for b in blocks for r in b["runs"] if r["status"] == "invalid"),
            "runs_failed": sum(1 for b in blocks for r in b["runs"] if r["status"] == "failed"),
            "runs_pending": sum(1 for b in blocks for r in b["runs"] if r["status"] == "pending"),
        },
    }
    if args.json:
        _emit(payload)
        return EXIT_OK

    print(f"data root: {payload['data_root']}")
    if not blocks:
        print("no blocks found under data/raw/{blocks,sweep}")
        return EXIT_OK
    for block in blocks:
        print(f"\n[{block['family']}] {block.get('block_id', block.get('path'))} kind={block.get('kind')} window_order={block.get('window_order')}")
        for run in block["runs"]:
            gates = f" failed={','.join(run['failed_gates'])}" if run["failed_gates"] else ""
            print(f"  {run['run_id']:<28} {run['case_id']:<14} {run['status']}{gates}")
    summary = payload["summary"]
    print(
        f"\nsummary: blocks={summary['blocks']} runs={summary['runs_total']} "
        f"valid={summary['runs_valid']} invalid={summary['runs_invalid']} failed={summary['runs_failed']} pending={summary['runs_pending']}"
    )
    return EXIT_OK


def cmd_analyze(args: argparse.Namespace) -> int:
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
    return EXIT_OK


def _not_available(name: str, detail: str) -> int:
    print(
        f"error: '{name}' {detail}\n"
        "This build (P2.1 foundation) implements validate, plan-block, status, and analyze only.\n"
        "Cluster execution arrives with the P2.2 runner; no experiment was executed.",
        file=sys.stderr,
    )
    return EXIT_NOT_AVAILABLE


def cmd_execute_stub(args: argparse.Namespace) -> int:
    design = load_design(getattr(args, "matrix", None))
    if args.command == "parity-test":
        case_id = getattr(args, "case", None)
        if case_id is not None and case_id not in design.runtime_case_ids:
            print(
                f"error: parity-test requires a runtime case ({', '.join(design.runtime_case_ids)}), got {case_id!r}",
                file=sys.stderr,
            )
            return EXIT_USAGE
    if args.command in ("run-block", "run-sweep-block") and getattr(args, "index", 0) < 1:
        print("error: --index must be >= 1", file=sys.stderr)
        return EXIT_USAGE
    if args.command == "run-confirmatory":
        blocks = getattr(args, "blocks", 0)
        if blocks < 2 or blocks % 2 != 0:
            print("error: run-confirmatory requires an even --blocks N >= 2 (protocol §8.2)", file=sys.stderr)
            return EXIT_USAGE
    return _not_available(args.command, "needs the cluster runner (Phase 2.2)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run-experiment.sh",
        description="Official entry point for the Kubernetes layered security benchmark (matrix v2-2x3).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--matrix", default=None, help="path to experiments/matrix.yaml (default: repository matrix)")
    parser.add_argument("--data-dir", default="data", help="data root relative to repository root (default: data)")
    parser.add_argument("--repo-root", default=None, help="repository root (default: detected from package location)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_validate = sub.add_parser("validate", help="validate experiments/matrix.yaml")
    p_validate.set_defaults(func=cmd_validate)

    p_plan = sub.add_parser("plan-block", help="print a seeded block plan without running anything")
    p_plan.add_argument("--index", type=int, required=True)
    p_plan.add_argument("--kind", choices=("pilot", "confirmatory", "sweep"), default="pilot")
    p_plan.add_argument("--blocks", type=int, default=None, help="batch size N used to derive counterbalanced window order")
    p_plan.add_argument("--window-order", choices=(WINDOW_INTER_FIRST, WINDOW_INTRA_FIRST), default=None)
    p_plan.add_argument("--master-seed", default=None)
    p_plan.add_argument("--git-commit", default=None)
    p_plan.add_argument("--out", default=None)
    p_plan.add_argument("--force", action="store_true")
    p_plan.set_defaults(func=cmd_plan_block)

    p_status = sub.add_parser("status", help="show block/run state under data/")
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=cmd_status)

    p_analyze = sub.add_parser("analyze", help="compute estimates from processed windows.csv")
    p_analyze.add_argument("--windows", default="data/processed/windows.csv")
    p_analyze.add_argument("--out", default="data/processed/analysis")
    p_analyze.add_argument("--alpha", type=float, default=DEFAULT_ALPHA)
    p_analyze.add_argument("--sesoi", type=float, default=DEFAULT_SESOI)
    p_analyze.add_argument("--n-boot", type=int, default=DEFAULT_N_BOOT)
    p_analyze.add_argument("--n-perm", type=int, default=DEFAULT_N_PERM)
    p_analyze.add_argument("--seed", type=int, default=20261220)
    p_analyze.set_defaults(func=cmd_analyze)

    p_cal = sub.add_parser("calibrate-qps", help="run QPS calibration on base (needs cluster; P2.2)")
    p_cal.add_argument("--topology", choices=("inter", "intra"), required=True)
    p_cal.set_defaults(func=cmd_execute_stub)

    p_parity = sub.add_parser("parity-test", help="run the Falco/Tetragon parity session (needs cluster; P2.2)")
    p_parity.add_argument("--case", default=None)
    p_parity.set_defaults(func=cmd_execute_stub)

    p_block = sub.add_parser("run-block", help="execute one main six-case block (needs cluster; P2.2)")
    p_block.add_argument("--index", type=int, required=True)
    p_block.add_argument("--kind", choices=("pilot", "confirmatory"), default="pilot")
    p_block.add_argument("--blocks", type=int, default=None)
    p_block.set_defaults(func=cmd_execute_stub)

    p_sweep = sub.add_parser("run-sweep-block", help="execute one RQ4 sweep block (needs cluster; P2.2)")
    p_sweep.add_argument("--index", type=int, required=True)
    p_sweep.set_defaults(func=cmd_execute_stub)

    p_pilot = sub.add_parser("run-pilot", help="execute pilot blocks (needs cluster; P2.2)")
    p_pilot.add_argument("--blocks", type=int, default=3)
    p_pilot.set_defaults(func=cmd_execute_stub)

    p_conf = sub.add_parser("run-confirmatory", help="execute frozen confirmatory blocks (needs cluster; P2.2)")
    p_conf.add_argument("--blocks", type=int, required=True)
    p_conf.set_defaults(func=cmd_execute_stub)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (MatrixError, DesignError, FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
