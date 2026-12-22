"""Command line interface behind ``scripts/run-experiment.sh`` (protocol §13.1).

Offline subcommands (no cluster required):

    validate       validate experiments/matrix.yaml
    plan-block     print the seeded plan for one block
    status         summarize block/run state under data/
    export         derive processed windows.csv, events.csv, detections.jsonl from raw data
    analyze        compute preregistered estimates from processed windows.csv

Cluster execution subcommands (Phase 2.2 runner, :class:`bench.cluster.ClusterBackend`):

    run-block        execute one main six-case block (pilot or confirmatory)
    run-sweep-block  execute one RQ4 sweep block
    run-pilot        execute a pilot batch (3-5 blocks, calibration only)
    run-confirmatory execute a frozen confirmatory batch (even N >= 2)

``calibrate-qps`` and ``parity-test`` are single-case Phase 2.5 sessions: the
QPS calibration ladder on the calibrated case, and the tagged-probe parity
check on a runtime case. Both require a cluster.

Exit codes: 0 success, 1 execution failure, 2 usage/configuration error,
3 cluster or runtime service not available.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import __version__
from .analysis import analyze_windows_csv
from .calibration import (
    CalibrationConfig,
    build_calibration_config,
    run_calibration_session,
)
from .design import (
    DesignError,
    WINDOW_INTER_FIRST,
    WINDOW_INTRA_FIRST,
    assign_window_orders,
    plan_main_block,
    plan_sweep_block,
)
from .export import ExportError, export_data
from .layout import data_root, read_json, write_json
from .matrix import Design, MatrixError, REPO_ROOT, load_design
from .parity import ParityConfig, build_parity_config, run_parity_session
from .runner import Backend, BackendError, Runner, RunnerError
from .settings import ExperimentSettings, build_settings
from .stats import DEFAULT_ALPHA, DEFAULT_N_BOOT, DEFAULT_N_PERM, DEFAULT_SESOI

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_NOT_AVAILABLE = 3

# CLI load override flags mapped to the canonical manifest/matrix keys.
_LOAD_FLAGS: tuple[tuple[str, str], ...] = (
    ("qps_inter", "QPS_inter"),
    ("qps_intra", "QPS_intra"),
    ("c_inter", "C_inter"),
    ("c_intra", "C_intra"),
    ("r_ref", "r_ref_exec_per_s"),
)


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


# --------------------------------------------------------------------------
# cluster factories (patched in tests to avoid a live cluster)
# --------------------------------------------------------------------------
def make_backend(
    design: Design,
    settings: ExperimentSettings | CalibrationConfig | ParityConfig,
    *,
    repo_root: Path,
) -> Backend:
    """Build the cluster backend for an execution command or session."""
    from .cluster import ClusterBackend

    return ClusterBackend(design, settings, repo_root=repo_root)


def make_runner(
    design: Design,
    settings: ExperimentSettings,
    backend: Backend,
    data_root_path: Path,
    *,
    git_commit: str = "",
) -> Runner:
    """Build the state-machine runner for an execution command."""
    return Runner(design, settings, backend, data_root_path, git_commit=git_commit)


# --------------------------------------------------------------------------
# offline subcommands
# --------------------------------------------------------------------------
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


def cmd_export(args: argparse.Namespace) -> int:
    repo_root, root = _resolve_roots(args)
    if args.out:
        out = Path(args.out)
        if not out.is_absolute():
            out = repo_root / out
    else:
        out = root / "processed"
    try:
        summary = export_data(root, out)
    except (ExportError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_FAILED
    _emit({"command": "export", **summary})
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


# --------------------------------------------------------------------------
# execution helpers
# --------------------------------------------------------------------------
def _resolve_roots(args: argparse.Namespace) -> tuple[Path, Path]:
    repo_args = Path(args.repo_root) if args.repo_root else None
    repo_root = repo_args if repo_args is not None else REPO_ROOT
    root = data_root(repo_args, args.data_dir)
    return repo_root, root


def _load_overrides(args: argparse.Namespace) -> dict[str, Any]:
    overrides: dict[str, Any] = {}
    for attribute, key in _LOAD_FLAGS:
        value = getattr(args, attribute, None)
        if value is not None:
            overrides[key] = value
    return overrides


def _confirmatory_option_error(args: argparse.Namespace, overrides: Mapping[str, Any]) -> str | None:
    if getattr(args, "window_order", None):
        return (
            "confirmatory window orders are derived from the frozen batch seed; "
            "--window-order is not allowed"
        )
    if getattr(args, "master_seed", None) is not None:
        return "confirmatory runs use the frozen master seed from the manifest; --master-seed is not allowed"
    if overrides:
        return (
            "confirmatory runs use the frozen loads from data/metadata/experiment-manifest.json; "
            "CLI load overrides are not allowed"
        )
    return None


def _cluster_unavailable(exc: Exception) -> int:
    print(
        f"error: {exc}\n"
        "The Kubernetes cluster and its runtime services are required for execution; "
        "no experiment was executed.",
        file=sys.stderr,
    )
    return EXIT_NOT_AVAILABLE


def _execute_blocks(
    *,
    command: str,
    design: Design,
    settings: ExperimentSettings,
    root: Path,
    repo_root: Path,
    invocations: Sequence[Mapping[str, Any]],
) -> int:
    """Preflight the backend, run the planned blocks, print a JSON summary."""
    from .cluster import BackendUnavailable

    try:
        backend = make_backend(design, settings, repo_root=repo_root)
    except BackendUnavailable as exc:
        return _cluster_unavailable(exc)
    except (BackendError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_FAILED

    try:
        try:
            preflight = backend.preflight()
        except BackendUnavailable as exc:
            return _cluster_unavailable(exc)
        except (BackendError, OSError) as exc:
            print(f"error: preflight failed: {exc}", file=sys.stderr)
            return EXIT_FAILED

        blocks: list[dict[str, Any]] = []
        failure: str | None = None
        runner = make_runner(design, settings, backend, root, git_commit=_git_commit())
        for invocation in invocations:
            try:
                if settings.kind == "sweep":
                    summary = runner.run_sweep_block(block_index=int(invocation["block_index"]))
                else:
                    summary = runner.run_main_block(
                        block_index=int(invocation["block_index"]),
                        kind=settings.kind,
                        window_order=str(invocation["window_order"]),
                    )
            except (RunnerError, BackendError, OSError) as exc:
                failure = str(exc)
                break
            blocks.append(summary)
            if summary.get("status") != "completed":
                break

        completed = (
            failure is None
            and len(blocks) == len(invocations)
            and all(block.get("status") == "completed" for block in blocks)
        )
        _emit(
            {
                "command": command,
                "kind": settings.kind,
                "data_root": str(root),
                "status": "completed" if completed else "failed",
                "preflight": preflight,
                "blocks": blocks,
            }
        )
        if failure is not None:
            print(f"error: {failure}", file=sys.stderr)
        return EXIT_OK if completed else EXIT_FAILED
    finally:
        try:
            backend.close()
        except Exception:  # pragma: no cover - defensive cleanup
            pass


# --------------------------------------------------------------------------
# execution subcommands
# --------------------------------------------------------------------------
def cmd_run_block(args: argparse.Namespace) -> int:
    if args.index < 1:
        print("error: --index must be >= 1", file=sys.stderr)
        return EXIT_USAGE
    design = load_design(args.matrix)
    repo_root, root = _resolve_roots(args)
    kind = args.kind
    overrides = _load_overrides(args)

    if kind == "confirmatory":
        option_error = _confirmatory_option_error(args, overrides)
        if option_error:
            print(f"error: {option_error}", file=sys.stderr)
            return EXIT_USAGE
        blocks = args.blocks
        if blocks is None or blocks < 2 or blocks % 2 != 0:
            print(
                "error: run-block --kind confirmatory requires an even --blocks N >= 2 (protocol §8.2)",
                file=sys.stderr,
            )
            return EXIT_USAGE
        if args.index > blocks:
            print(f"error: --index {args.index} is outside --blocks {blocks}", file=sys.stderr)
            return EXIT_USAGE
    elif args.window_order is None:
        if not args.blocks:
            print(
                "error: pass --blocks <N> (batch size) or --window-order to run a pilot block",
                file=sys.stderr,
            )
            return EXIT_USAGE
        if args.index > args.blocks:
            print(f"error: --index {args.index} is outside --blocks {args.blocks}", file=sys.stderr)
            return EXIT_USAGE

    settings = build_settings(
        design,
        kind=kind,
        data_root=root,
        master_seed=args.master_seed,
        load_overrides=overrides,
    )
    if kind == "pilot" and args.window_order is not None:
        window_order = args.window_order
    else:
        orders = assign_window_orders(
            range(1, args.blocks + 1), kind=kind, master_seed=settings.master_seed
        )
        window_order = orders[args.index]

    return _execute_blocks(
        command="run-block",
        design=design,
        settings=settings,
        root=root,
        repo_root=repo_root,
        invocations=[{"block_index": args.index, "window_order": window_order}],
    )


def cmd_run_sweep_block(args: argparse.Namespace) -> int:
    if args.index < 1:
        print("error: --index must be >= 1", file=sys.stderr)
        return EXIT_USAGE
    design = load_design(args.matrix)
    repo_root, root = _resolve_roots(args)
    overrides = _load_overrides(args)
    settings = build_settings(
        design,
        kind="sweep",
        data_root=root,
        master_seed=args.master_seed,
        load_overrides=overrides,
    )
    return _execute_blocks(
        command="run-sweep-block",
        design=design,
        settings=settings,
        root=root,
        repo_root=repo_root,
        invocations=[{"block_index": args.index}],
    )


def cmd_run_pilot(args: argparse.Namespace) -> int:
    blocks = args.blocks
    if blocks is None or blocks < 3 or blocks > 5:
        print(
            "error: run-pilot requires --blocks between 3 and 5 (protocol §8.2)",
            file=sys.stderr,
        )
        return EXIT_USAGE
    design = load_design(args.matrix)
    repo_root, root = _resolve_roots(args)
    overrides = _load_overrides(args)
    settings = build_settings(
        design,
        kind="pilot",
        data_root=root,
        master_seed=args.master_seed,
        load_overrides=overrides,
    )
    orders = assign_window_orders(
        range(1, blocks + 1), kind="pilot", master_seed=settings.master_seed
    )
    invocations = [
        {"block_index": index, "window_order": orders[index]} for index in range(1, blocks + 1)
    ]
    return _execute_blocks(
        command="run-pilot",
        design=design,
        settings=settings,
        root=root,
        repo_root=repo_root,
        invocations=invocations,
    )


def cmd_run_confirmatory(args: argparse.Namespace) -> int:
    blocks = args.blocks
    if blocks < 2 or blocks % 2 != 0:
        print(
            "error: run-confirmatory requires an even --blocks N >= 2 (protocol §8.2)",
            file=sys.stderr,
        )
        return EXIT_USAGE
    overrides = _load_overrides(args)
    option_error = _confirmatory_option_error(args, overrides)
    if option_error:
        print(f"error: {option_error}", file=sys.stderr)
        return EXIT_USAGE
    design = load_design(args.matrix)
    repo_root, root = _resolve_roots(args)
    settings = build_settings(design, kind="confirmatory", data_root=root)
    orders = assign_window_orders(
        range(1, blocks + 1), kind="confirmatory", master_seed=settings.master_seed
    )
    invocations = [
        {"block_index": index, "window_order": orders[index]} for index in range(1, blocks + 1)
    ]
    return _execute_blocks(
        command="run-confirmatory",
        design=design,
        settings=settings,
        root=root,
        repo_root=repo_root,
        invocations=invocations,
    )


# --------------------------------------------------------------------------
# calibration / parity sessions (P2.5)
# --------------------------------------------------------------------------
def _execute_session(
    *,
    command: str,
    design: Design,
    config: CalibrationConfig | ParityConfig,
    root: Path,
    repo_root: Path,
    run_session: Callable[[Backend], dict[str, Any]],
    extras: Mapping[str, Any] | None = None,
) -> int:
    """Preflight the backend, run one session, print a JSON summary."""
    from .cluster import BackendUnavailable

    try:
        backend = make_backend(design, config, repo_root=repo_root)
    except BackendUnavailable as exc:
        return _cluster_unavailable(exc)
    except (BackendError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_FAILED

    try:
        try:
            preflight = backend.preflight()
        except BackendUnavailable as exc:
            return _cluster_unavailable(exc)
        except (BackendError, OSError) as exc:
            print(f"error: preflight failed: {exc}", file=sys.stderr)
            return EXIT_FAILED

        failure: str | None = None
        try:
            report = run_session(backend)
        except (RunnerError, BackendError, OSError) as exc:
            failure = str(exc)
            report = None
        passed = bool(report and report.get("passed"))
        payload: dict[str, Any] = {
            "command": command,
            "kind": config.kind,
            "data_root": str(root),
            "status": "completed" if passed else "failed",
            "preflight": preflight,
            "session_id": None if report is None else report.get("session_id"),
            "session_dir": None if report is None else report.get("session_dir"),
            "report": report,
            "passed": passed,
        }
        if extras:
            payload.update(extras)
        _emit(payload)
        if failure is not None:
            print(f"error: {failure}", file=sys.stderr)
        return EXIT_OK if passed else EXIT_FAILED
    finally:
        try:
            backend.close()
        except Exception:  # pragma: no cover - defensive cleanup
            pass


def cmd_calibrate_qps(args: argparse.Namespace) -> int:
    design = load_design(args.matrix)
    repo_root, root = _resolve_roots(args)
    config = build_calibration_config(
        design,
        topology=args.topology,
        connections=args.connections,
        ladder=args.ladder,
        data_root=root,
    )
    return _execute_session(
        command="calibrate-qps",
        design=design,
        config=config,
        root=root,
        repo_root=repo_root,
        run_session=lambda backend: run_calibration_session(design, config, backend),
        extras={"topology": config.topology, "case_id": config.case_id},
    )


def cmd_parity_test(args: argparse.Namespace) -> int:
    design = load_design(args.matrix)
    repo_root, root = _resolve_roots(args)
    config = build_parity_config(design, case_id=args.case, data_root=root)
    return _execute_session(
        command="parity-test",
        design=design,
        config=config,
        root=root,
        repo_root=repo_root,
        run_session=lambda backend: run_parity_session(design, config, backend),
        extras={"case_id": config.case_id},
    )


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------
def _add_seed_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--master-seed",
        default=None,
        help="master seed (pilot/sweep only; confirmatory uses the frozen manifest seed)",
    )


def _add_load_options(parser: argparse.ArgumentParser, *, include_intra: bool = True) -> None:
    parser.add_argument("--qps-inter", dest="qps_inter", default=None, help="override QPS_inter (pilot/sweep)")
    parser.add_argument("--c-inter", dest="c_inter", default=None, help="override C_inter (pilot/sweep)")
    if include_intra:
        parser.add_argument("--qps-intra", dest="qps_intra", default=None, help="override QPS_intra (pilot only)")
        parser.add_argument("--c-intra", dest="c_intra", default=None, help="override C_intra (pilot only)")
    parser.add_argument("--r-ref", dest="r_ref", default=None, help="override r_ref_exec_per_s (pilot/sweep)")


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

    p_export = sub.add_parser(
        "export", help="derive processed windows.csv, events.csv and detections.jsonl from raw data"
    )
    p_export.add_argument("--out", default=None, help="output directory (default: <data-dir>/processed)")
    p_export.set_defaults(func=cmd_export)

    p_analyze = sub.add_parser("analyze", help="compute estimates from processed windows.csv")
    p_analyze.add_argument("--windows", default="data/processed/windows.csv")
    p_analyze.add_argument("--out", default="data/processed/analysis")
    p_analyze.add_argument("--alpha", type=float, default=DEFAULT_ALPHA)
    p_analyze.add_argument("--sesoi", type=float, default=DEFAULT_SESOI)
    p_analyze.add_argument("--n-boot", type=int, default=DEFAULT_N_BOOT)
    p_analyze.add_argument("--n-perm", type=int, default=DEFAULT_N_PERM)
    p_analyze.add_argument("--seed", type=int, default=20261220)
    p_analyze.set_defaults(func=cmd_analyze)

    p_cal = sub.add_parser(
        "calibrate-qps", help="run the QPS ladder on the calibrated case (needs a cluster)"
    )
    p_cal.add_argument("--topology", choices=("inter", "intra"), required=True)
    p_cal.add_argument(
        "--connections", type=int, required=True, help="fixed Fortio connection count C_<topology>"
    )
    p_cal.add_argument(
        "--ladder", required=True, help="comma-separated ascending QPS levels (at least 8)"
    )
    p_cal.set_defaults(func=cmd_calibrate_qps)

    p_parity = sub.add_parser(
        "parity-test", help="run the Falco/Tetragon parity session (needs a cluster)"
    )
    p_parity.add_argument("--case", default=None, help="runtime case to test (required)")
    p_parity.set_defaults(func=cmd_parity_test)

    p_block = sub.add_parser("run-block", help="execute one main six-case block (needs a cluster)")
    p_block.add_argument("--index", type=int, required=True)
    p_block.add_argument("--kind", choices=("pilot", "confirmatory"), default="pilot")
    p_block.add_argument("--blocks", type=int, default=None, help="batch size N used to derive window orders")
    p_block.add_argument("--window-order", choices=(WINDOW_INTER_FIRST, WINDOW_INTRA_FIRST), default=None)
    _add_seed_option(p_block)
    _add_load_options(p_block)
    p_block.set_defaults(func=cmd_run_block)

    p_sweep = sub.add_parser("run-sweep-block", help="execute one RQ4 sweep block (needs a cluster)")
    p_sweep.add_argument("--index", type=int, required=True)
    _add_seed_option(p_sweep)
    _add_load_options(p_sweep, include_intra=False)
    p_sweep.set_defaults(func=cmd_run_sweep_block)

    p_pilot = sub.add_parser("run-pilot", help="execute pilot blocks 3-5 (needs a cluster; calibration only)")
    p_pilot.add_argument("--blocks", type=int, default=3)
    _add_seed_option(p_pilot)
    _add_load_options(p_pilot)
    p_pilot.set_defaults(func=cmd_run_pilot)

    p_conf = sub.add_parser("run-confirmatory", help="execute frozen confirmatory blocks (needs a cluster)")
    p_conf.add_argument("--blocks", type=int, required=True)
    p_conf.add_argument("--window-order", choices=(WINDOW_INTER_FIRST, WINDOW_INTRA_FIRST), default=None, help=argparse.SUPPRESS)
    _add_seed_option(p_conf)
    _add_load_options(p_conf)
    p_conf.set_defaults(func=cmd_run_confirmatory)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (MatrixError, DesignError, FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
