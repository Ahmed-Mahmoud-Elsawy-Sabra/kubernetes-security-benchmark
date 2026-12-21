"""Experiment settings resolved from ``experiments/matrix.yaml`` and the manifest.

The matrix is the single source of truth for the design (case IDs, windows,
rates, thresholds). ``data/metadata/experiment-manifest.json`` records the
study-level values that are decided during the pilot and frozen in
pre-registration v1: the master seed, the calibrated loads (``QPS_inter``,
``QPS_intra``, ``C_inter``, ``C_intra``), and the freeze marker.

This module never invents a load value. A main run cannot start without
calibrated loads; confirmatory runs additionally require the freeze marker in
the manifest (protocol §13.3) and reject CLI overrides of frozen values.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .matrix import Design

MANIFEST_RELPATH = Path("metadata") / "experiment-manifest.json"
_LOAD_KEYS = frozenset({"QPS_inter", "QPS_intra", "C_inter", "C_intra"})

ORCHESTRATOR_NODES: tuple[str, ...] = ("cp-1", "worker-1", "worker-2")
WORKER_NODES: tuple[str, ...] = ("worker-1", "worker-2")
TENANT_NAMESPACES: tuple[str, ...] = ("tenant-a", "tenant-b", "tenant-c")
MEASUREMENT_NAMESPACE = "tenant-a"

# Candidate network policy set, frozen in v1 (protocol §2.1/§10 G6).
NETWORK_POLICY_SET: tuple[str, ...] = (
    "default-deny-all",
    "allow-dns-egress",
    "allow-same-tenant",
)

# Candidate retry policy (protocol §14.2): 1 initial attempt + 2 retries.
MAX_ATTEMPTS = 3
RETRY_BACKOFF_SECONDS = 30.0

# Candidate cool-down after a run before the next case (protocol §9.1 t8 has
# no frozen value yet; recorded here so the orchestrator has one constant).
COOLDOWN_SECONDS = 30.0

# Candidate load tolerance and time-sync threshold (protocol §15).
LOAD_TOLERANCE_PCT = 5.0
CHRONY_OFFSET_MAX_MS = 5.0
VALIDITY_PROBE_COUNT = 20
VALIDITY_PROBE_RATE_PER_S = 1.0
VALIDITY_PROBE_REQUIRED_FRACTION = 1.0


class SettingsError(ValueError):
    """Raised when settings are missing or inconsistent with the design."""


@dataclass(frozen=True)
class Placement:
    """One workload that must exist on a planned node (protocol §2.1)."""

    namespace: str
    app: str
    node: str
    role: str = ""
    workload: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "namespace": self.namespace,
            "app": self.app,
            "node": self.node,
            "role": self.role,
            "workload": self.workload or self.app,
        }


# Fixed placement plan. ``web-w1``/``web-w2``/``probe-generator`` are the
# tenant-a measurement workloads; tenant-b/c workloads exist for the G2
# cross-tenant probes. tenant-b/c node placement is the candidate recorded in
# docs/migration-plan.md (F4) and is frozen in pre-registration v1.
PLACEMENT_PLAN: tuple[Placement, ...] = (
    Placement("tenant-a", "web-w1", "worker-1", "intra-node HTTP server", "web-w1"),
    Placement("tenant-a", "web-w2", "worker-2", "inter-node HTTP server", "web-w2"),
    Placement("tenant-a", "probe-generator", "worker-1", "runtime event generator", "probe-generator"),
    Placement("tenant-b", "web", "worker-2", "cross-tenant probe target", "web"),
    Placement("tenant-b", "test-client", "worker-2", "cross-tenant probe client", "test-client"),
    Placement("tenant-c", "web", "worker-2", "cross-tenant probe target", "web"),
    Placement("tenant-c", "test-client", "worker-2", "cross-tenant probe client", "test-client"),
)

# Long-lived Deployments expected by G6 (probe-generator included). Fortio is
# executed as per-window Kubernetes Jobs labelled ``app=fortio-client`` and
# pinned to worker-1; each window records the Fortio pod placement.
EXPECTED_DEPLOYMENTS: tuple[tuple[str, str], ...] = (
    ("tenant-a", "web-w1"),
    ("tenant-a", "web-w2"),
    ("tenant-a", "probe-generator"),
    ("tenant-b", "web"),
    ("tenant-b", "test-client"),
    ("tenant-c", "web"),
    ("tenant-c", "test-client"),
)

EXPECTED_SERVICES: tuple[tuple[str, str], ...] = (
    ("tenant-a", "web-w1"),
    ("tenant-a", "web-w2"),
    ("tenant-b", "web"),
    ("tenant-c", "web"),
)


@dataclass(frozen=True)
class LoadSettings:
    qps_inter: float
    qps_intra: float
    connections_inter: int
    connections_intra: int
    r_ref_exec_per_s: float

    def to_dict(self) -> dict[str, float]:
        return {
            "QPS_inter": self.qps_inter,
            "QPS_intra": self.qps_intra,
            "C_inter": self.connections_inter,
            "C_intra": self.connections_intra,
            "r_ref_exec_per_s": self.r_ref_exec_per_s,
        }


@dataclass(frozen=True)
class WindowSettings:
    warmup_seconds: float
    measurement_seconds: float
    quiescence_seconds: float
    quiescence_max_wait_seconds: float
    cooldown_seconds: float
    sweep_warmup_seconds: float
    sweep_min_events: int

    def sweep_measurement_seconds(self, rate_exec_per_s: float) -> float:
        if rate_exec_per_s <= 0:
            raise SettingsError("sweep rate must be > 0")
        return max(self.measurement_seconds, math.ceil(self.sweep_min_events / rate_exec_per_s))


@dataclass(frozen=True)
class Thresholds:
    load_tolerance_pct: float = LOAD_TOLERANCE_PCT
    chrony_offset_max_ms: float = CHRONY_OFFSET_MAX_MS
    validity_probe_count: int = VALIDITY_PROBE_COUNT
    validity_probe_rate_per_s: float = VALIDITY_PROBE_RATE_PER_S
    validity_probe_required_fraction: float = VALIDITY_PROBE_REQUIRED_FRACTION
    fortio_cpu_limit_pct_max: float = 60.0
    fortio_throttled_periods_max: int = 0
    generator_cpu_limit_pct_max: float = 25.0
    max_attempts: int = MAX_ATTEMPTS


@dataclass(frozen=True)
class ExperimentSettings:
    matrix_id: str
    kind: str
    master_seed: str
    loads: LoadSettings
    windows: WindowSettings
    thresholds: Thresholds
    manifest_path: Path | None
    prereg_frozen: bool
    placement: tuple[Placement, ...] = PLACEMENT_PLAN

    def to_dict(self) -> dict[str, Any]:
        return {
            "matrix_id": self.matrix_id,
            "kind": self.kind,
            "master_seed": self.master_seed,
            "loads": self.loads.to_dict(),
            "windows": {
                "warmup_seconds": self.windows.warmup_seconds,
                "measurement_seconds": self.windows.measurement_seconds,
                "quiescence_seconds": self.windows.quiescence_seconds,
                "quiescence_max_wait_seconds": self.windows.quiescence_max_wait_seconds,
                "cooldown_seconds": self.windows.cooldown_seconds,
                "sweep_warmup_seconds": self.windows.sweep_warmup_seconds,
                "sweep_min_events": self.windows.sweep_min_events,
            },
            "thresholds": self.thresholds.__dict__,
            "manifest_path": None if self.manifest_path is None else str(self.manifest_path),
            "prereg_frozen": self.prereg_frozen,
        }


# --------------------------------------------------------------------------
# manifest
# --------------------------------------------------------------------------
def manifest_path(data_root: Path) -> Path:
    return Path(data_root) / MANIFEST_RELPATH


def load_manifest(data_root: Path) -> dict[str, Any]:
    import json

    path = manifest_path(data_root)
    if not path.is_file():
        return {}
    with path.open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, dict):
        raise SettingsError(f"{path}: manifest root must be a JSON object")
    return payload


def _positive_number(value: Any, name: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise SettingsError(f"{name} must be a number, got {value!r}") from exc
    if not math.isfinite(number) or number <= 0:
        raise SettingsError(f"{name} must be a positive finite number, got {value!r}")
    return number


def _positive_int(value: Any, name: str) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise SettingsError(f"{name} must be an integer, got {value!r}") from exc
    if number < 1:
        raise SettingsError(f"{name} must be >= 1, got {value!r}")
    return number


def _manifest_loads(manifest: Mapping[str, Any]) -> dict[str, Any]:
    raw = manifest.get("loads")
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise SettingsError("manifest 'loads' must be a JSON object")
    return dict(raw)


def _resolve_loads(
    design: Design,
    manifest: Mapping[str, Any],
    *,
    kind: str,
    overrides: Mapping[str, Any] | None,
    require_intra: bool,
) -> LoadSettings:
    # Manifest and override keys use the canonical matrix parameter names:
    # QPS_inter, QPS_intra, C_inter, C_intra (plus optional r_ref_exec_per_s).
    raw = _manifest_loads(manifest)
    overrides = dict(overrides or {})
    if kind == "confirmatory" and overrides:
        raise SettingsError(
            "confirmatory runs use the frozen loads from "
            "data/metadata/experiment-manifest.json; CLI load overrides are not allowed"
        )
    unknown = sorted(key for key in overrides if key not in _LOAD_KEYS and key != "r_ref_exec_per_s")
    if unknown:
        raise SettingsError(f"unknown load override(s): {', '.join(unknown)}")
    raw.update(overrides)

    if raw.get("r_ref_exec_per_s") in (None, ""):
        reference = design.raw.get("runtime_reference_stream") or {}
        raw["r_ref_exec_per_s"] = reference.get("rate_exec_per_s")

    required = ["QPS_inter", "C_inter"]
    if require_intra:
        required += ["QPS_intra", "C_intra"]
    missing = [key for key in required if raw.get(key) in (None, "")]
    if missing:
        source = "data/metadata/experiment-manifest.json"
        names = ", ".join(missing)
        if kind == "confirmatory":
            raise SettingsError(
                f"confirmatory run requires frozen loads in {source}: missing {names}"
            )
        raise SettingsError(
            f"missing calibrated loads ({names}); record them in {source} "
            "or pass the corresponding --qps-* / --c-* options for a pilot run"
        )

    qps_inter = _positive_number(raw["QPS_inter"], "QPS_inter")
    qps_intra = _positive_number(raw["QPS_intra"], "QPS_intra") if require_intra else 0.0
    connections_inter = _positive_int(raw["C_inter"], "C_inter")
    connections_intra = _positive_int(raw["C_intra"], "C_intra") if require_intra else 1
    r_ref = _positive_number(raw["r_ref_exec_per_s"], "r_ref_exec_per_s")
    return LoadSettings(
        qps_inter=qps_inter,
        qps_intra=qps_intra,
        connections_inter=connections_inter,
        connections_intra=connections_intra,
        r_ref_exec_per_s=r_ref,
    )


def _resolve_windows(design: Design) -> WindowSettings:
    raw = design.raw.get("measurement_windows") or {}
    sweep = design.raw.get("event_rate_sweep") or {}
    warmup = _positive_number(raw.get("warmup_seconds"), "measurement_windows.warmup_seconds")
    measurement = _positive_number(raw.get("measurement_seconds"), "measurement_windows.measurement_seconds")
    quiescence = _positive_number(raw.get("quiescence_seconds"), "measurement_windows.quiescence_seconds")
    quiescence_max = _positive_number(
        raw.get("quiescence_max_wait_seconds"), "measurement_windows.quiescence_max_wait_seconds"
    )
    if quiescence_max < quiescence:
        raise SettingsError("quiescence_max_wait_seconds must be >= quiescence_seconds")
    sweep_warmup = _positive_number(sweep.get("warmup_seconds"), "event_rate_sweep.warmup_seconds")
    sweep_min_events = _positive_int(sweep.get("min_events_per_window"), "event_rate_sweep.min_events_per_window")
    return WindowSettings(
        warmup_seconds=warmup,
        measurement_seconds=measurement,
        quiescence_seconds=quiescence,
        quiescence_max_wait_seconds=quiescence_max,
        cooldown_seconds=COOLDOWN_SECONDS,
        sweep_warmup_seconds=sweep_warmup,
        sweep_min_events=sweep_min_events,
    )


def _resolve_thresholds(design: Design) -> Thresholds:
    calibration = design.raw.get("qps_calibration") or {}
    headroom = calibration.get("fortio_headroom") or {}
    reference = design.raw.get("runtime_reference_stream") or {}
    return Thresholds(
        fortio_cpu_limit_pct_max=_positive_number(
            headroom.get("cpu_limit_pct_max"), "qps_calibration.fortio_headroom.cpu_limit_pct_max"
        ),
        fortio_throttled_periods_max=int(headroom.get("throttled_periods_max", 0)),
        generator_cpu_limit_pct_max=_positive_number(
            reference.get("generator_headroom_cpu_limit_pct_max"),
            "runtime_reference_stream.generator_headroom_cpu_limit_pct_max",
        ),
    )


def build_settings(
    design: Design,
    *,
    kind: str,
    data_root: Path,
    master_seed: str | None = None,
    load_overrides: Mapping[str, Any] | None = None,
) -> ExperimentSettings:
    """Resolve everything an execution command needs, or raise ``SettingsError``."""
    if kind not in ("pilot", "confirmatory", "sweep"):
        raise SettingsError("kind must be 'pilot', 'confirmatory', or 'sweep'")

    manifest = load_manifest(data_root)
    manifest_matrix = manifest.get("matrix_id")
    if manifest_matrix not in (None, "") and str(manifest_matrix) != design.matrix_id:
        raise SettingsError(
            f"manifest matrix_id {manifest_matrix!r} does not match experiments/matrix.yaml "
            f"({design.matrix_id!r})"
        )

    prereg = manifest.get("preregistration") or {}
    frozen = bool(prereg.get("frozen")) if isinstance(prereg, Mapping) else False
    frozen_version = str(prereg.get("version", "")) if isinstance(prereg, Mapping) else ""

    manifest_seed = manifest.get("master_seed")
    manifest_seed = None if manifest_seed in (None, "") else str(manifest_seed)
    if kind == "confirmatory":
        if master_seed is not None and master_seed != manifest_seed:
            raise SettingsError(
                "confirmatory runs use the frozen master seed from the manifest; "
                "--master-seed is not allowed"
            )
        if manifest_seed is None:
            raise SettingsError(
                "confirmatory run requires master_seed in data/metadata/experiment-manifest.json"
            )
        if not frozen or frozen_version != "v1":
            raise SettingsError(
                "confirmatory run requires pre-registration v1 to be recorded in "
                "data/metadata/experiment-manifest.json "
                '(preregistration: {"version": "v1", "frozen": true})'
            )
    else:
        resolved_seed = master_seed or manifest_seed
        if resolved_seed is None:
            raise SettingsError(
                "a master seed is required: pass --master-seed or record it in "
                "data/metadata/experiment-manifest.json"
            )
        manifest_seed = resolved_seed

    loads = _resolve_loads(
        design,
        manifest,
        kind=kind,
        overrides=load_overrides,
        require_intra=(kind != "sweep"),
    )
    return ExperimentSettings(
        matrix_id=design.matrix_id,
        kind=kind,
        master_seed=manifest_seed or "",
        loads=loads,
        windows=_resolve_windows(design),
        thresholds=_resolve_thresholds(design),
        manifest_path=manifest_path(data_root) if manifest else None,
        prereg_frozen=frozen,
    )
