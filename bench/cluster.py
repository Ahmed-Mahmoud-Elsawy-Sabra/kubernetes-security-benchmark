"""Kubernetes cluster backend for the P2.2 runner (protocol §2, §6, §9-§13).

``ClusterBackend`` implements every side effect the runner needs: case
reconciliation (``scripts/configure-case.sh``), snapshot collection
(``scripts/collect-snapshot.sh``), structured cluster observation for gates
G1/G6, G2 connectivity probes (``scripts/run-network-tests.sh``), validity
probes for G3, and the per-window warm-up/measurement sequence (Fortio Job,
``probe-generator`` HTTP control, chrony, Prometheus metrics).

All external interactions go through injectable seams (:class:`CommandRunner`,
``urlopen``, :class:`~bench.prometheus.PrometheusClient`, clock/sleep) so the
parsers and orchestration logic are unit-tested without a cluster. The live
cluster path is intentionally **not yet exercised**; it is validated in P2.3
and P2.4.

Generator HTTP contract (implemented in P2.4)::

    POST /run   stream:   {"mode":"stream","run_id":...,"block_id":...,
                           "case_id":...,"window_id":...,"topology":...,
                           "rate":<exec/s>}
                validity: {"mode":"validity","run_id":...,"count":N,
                           "interval_s":s}
    POST /stop  stop the active stream/validity run and return to idle
    GET  /status {"state":"idle"|"streaming"|"validity"|"done",
                  "mode":..., "done":bool, ...}
    GET  /healthz

Logs are read after the window closes (never while it is active):
``/var/log/probe-generator/stream-<run_id>-<window_id>.jsonl`` and
``/var/log/probe-generator/validity-<run_id>.jsonl``.
"""

from __future__ import annotations

import json
import math
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .matrix import REPO_ROOT, Design
from .prometheus import (
    DEFAULT_TIMEOUT_SECONDS as DEFAULT_PROMETHEUS_TIMEOUT_SECONDS,
    PrometheusClient,
    PrometheusError,
    build_instant_stabilization_queries,
    build_supporting_metric_queries,
    build_window_metric_queries,
    container_cpu_query,
    container_throttled_periods_query,
)
from .runner import Backend, BackendError, WindowSpec
from .settings import (
    EXPECTED_SERVICES,
    ORCHESTRATOR_NODES,
    TENANT_NAMESPACES,
    ExperimentSettings,
)

# --------------------------------------------------------------------------
# candidate operational constants (frozen in pre-registration v1)
# --------------------------------------------------------------------------
FORTIO_NAMESPACE = "tenant-a"
FORTIO_APP = "fortio-client"
FORTIO_CONTAINER = "fortio"
GENERATOR_NAMESPACE = "tenant-a"
GENERATOR_APP = "probe-generator"
GENERATOR_LOG_DIR = "/var/log/probe-generator"

DEFAULT_GENERATOR_URL = "http://probe-generator.tenant-a.svc.cluster.local:8080"
DEFAULT_PROMETHEUS_URL = "http://cp-1:9090"
DEFAULT_FORTIO_IMAGE = "fortio/fortio:1.77.0"
DEFAULT_HTTP_TIMEOUT_SECONDS = 15.0
DEFAULT_POLL_INTERVAL_SECONDS = 2.0
POD_START_TIMEOUT_SECONDS = 120.0
JOB_GRACE_SECONDS = 120.0
VALIDITY_GRACE_SECONDS = 60.0
GENERATOR_IDLE_TIMEOUT_SECONDS = 30.0
GENERATOR_POLL_SECONDS = 0.5
DETECTION_SETTLE_SECONDS = 1.0
PROMETHEUS_INGEST_WAIT_SECONDS = 2.5
QUIESCENCE_POLL_SECONDS = 5.0
QUIESCENCE_CPU_TOLERANCE_CORES = 0.10
QUIESCENCE_MEMORY_TOLERANCE_MIB = 32.0
QUIESCENCE_PERCENT_TOLERANCE = 5.0

TOOL_NAMESPACES: dict[str, str] = {"falco": "falco", "tetragon": "kube-system"}
TOOL_SELECTORS: dict[str, str] = {
    "falco": "app.kubernetes.io/name=falco",
    "tetragon": "app.kubernetes.io/name=tetragon",
}
TOOL_DAEMONSETS: dict[str, tuple[str, str]] = {
    "falco": ("falco", "falco"),
    "tetragon": ("kube-system", "tetragon"),
}
TETRAGON_TRACING_POLICY_CRD = "tracingpolicies.cilium.io"

_MISSING_RESOURCE_RE = re.compile(
    r"(the server doesn't have a resource type|the server could not find the requested resource|"
    r"no matches for kind|notfound|not found)",
    re.IGNORECASE,
)


class BackendUnavailable(BackendError):
    """The cluster or a required runtime service is not available (CLI exit 3)."""


class ChronyParseError(ValueError):
    """Raised when ``chronyc tracking`` output has no parsable system offset."""


# --------------------------------------------------------------------------
# command execution
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class SubprocessRunner:
    """Run local commands; missing executables raise :class:`BackendUnavailable`."""

    def __init__(self, default_timeout: float = 120.0) -> None:
        self.default_timeout = default_timeout

    def run(
        self,
        argv: Sequence[str],
        *,
        input_text: str | None = None,
        timeout: float | None = None,
    ) -> CommandResult:
        args = [str(item) for item in argv]
        effective_timeout = self.default_timeout if timeout is None else timeout
        try:
            completed = subprocess.run(
                args,
                input=input_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=effective_timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise BackendUnavailable(f"required executable not found: {args[0]}") from exc
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout or ""
            stderr = exc.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8", errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", errors="replace")
            return CommandResult(
                tuple(args),
                124,
                stdout,
                f"{stderr}\ncommand timed out after {effective_timeout:g}s".strip(),
            )
        except OSError as exc:
            raise BackendError(f"cannot execute {args[0]}: {exc}") from exc
        return CommandResult(
            tuple(args),
            completed.returncode,
            completed.stdout or "",
            completed.stderr or "",
        )


def _tail(text: str | None, limit: int = 500) -> str:
    cleaned = " ".join((text or "").split())
    if len(cleaned) <= limit:
        return cleaned
    return "..." + cleaned[-limit:]


# --------------------------------------------------------------------------
# pure Kubernetes / chrony / Fortio parsers
# --------------------------------------------------------------------------
def parse_cpu_quantity(value: Any) -> float | None:
    """Parse a Kubernetes CPU quantity (``500m``, ``2``, ``1.5``) to cores."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"invalid CPU quantity: {value!r}")
    if isinstance(value, (int, float)):
        number = float(value)
        if not math.isfinite(number) or number < 0:
            raise ValueError(f"invalid CPU quantity: {value!r}")
        return number
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("m"):
        try:
            number = float(text[:-1]) / 1000.0
        except ValueError as exc:
            raise ValueError(f"invalid CPU quantity: {value!r}") from exc
    else:
        try:
            number = float(text)
        except ValueError as exc:
            raise ValueError(f"invalid CPU quantity: {value!r}") from exc
    if not math.isfinite(number) or number < 0:
        raise ValueError(f"invalid CPU quantity: {value!r}")
    return number


def parse_nodes(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    for item in document.get("items") or []:
        if not isinstance(item, Mapping):
            continue
        meta = item.get("metadata") or {}
        status = item.get("status") or {}
        labels = meta.get("labels") or {}
        conditions = status.get("conditions") or []
        ready = any(
            condition.get("type") == "Ready" and condition.get("status") == "True"
            for condition in conditions
            if isinstance(condition, Mapping)
        )
        roles = [
            role
            for role in ("control-plane", "master")
            if f"node-role.kubernetes.io/{role}" in labels
        ] or ["worker"]
        info = status.get("nodeInfo") or {}
        nodes.append(
            {
                "name": meta.get("name"),
                "ready": ready,
                "roles": roles,
                "kubelet_version": info.get("kubeletVersion"),
                "container_runtime": info.get("containerRuntimeVersion"),
                "kernel": info.get("kernelVersion"),
                "os_image": info.get("osImage"),
            }
        )
    return nodes


def parse_pods(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    pods: list[dict[str, Any]] = []
    for item in document.get("items") or []:
        if not isinstance(item, Mapping):
            continue
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        status = item.get("status") or {}
        labels = meta.get("labels") or {}
        statuses = [entry for entry in status.get("containerStatuses") or [] if isinstance(entry, Mapping)]
        conditions = [entry for entry in status.get("conditions") or [] if isinstance(entry, Mapping)]
        ready = any(
            condition.get("type") == "Ready" and condition.get("status") == "True"
            for condition in conditions
        )
        restart_count = 0
        container_issues: list[str] = []
        image = None
        container_id = None
        for entry in statuses:
            try:
                restart_count += int(entry.get("restartCount") or 0)
            except (TypeError, ValueError):
                pass
            if image is None and entry.get("image"):
                image = entry.get("image")
            if container_id is None and entry.get("containerID"):
                container_id = entry.get("containerID")
            name = entry.get("name") or "container"
            state = entry.get("state") or {}
            if isinstance(state, Mapping):
                waiting = state.get("waiting") or {}
                if isinstance(waiting, Mapping) and waiting.get("reason"):
                    container_issues.append(f"{name}: waiting {waiting['reason']}")
                terminated = state.get("terminated") or {}
                if isinstance(terminated, Mapping):
                    exit_code = terminated.get("exitCode")
                    if exit_code not in (0, None):
                        reason = terminated.get("reason") or "error"
                        container_issues.append(f"{name}: terminated {reason} (exit {exit_code})")
        if image is None:
            containers = spec.get("containers") or []
            if containers and isinstance(containers[0], Mapping):
                image = containers[0].get("image")
        pods.append(
            {
                "namespace": meta.get("namespace"),
                "name": meta.get("name"),
                "app": labels.get("app"),
                "node": spec.get("nodeName"),
                "pod_ip": status.get("podIP"),
                "phase": status.get("phase"),
                "ready": ready,
                "restart_count": restart_count,
                "image": image,
                "container_id": container_id,
                "start_time": status.get("startTime"),
                "labels": dict(labels),
                "container_issues": container_issues,
            }
        )
    return pods


def parse_deployments(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    deployments: list[dict[str, Any]] = []
    for item in document.get("items") or []:
        if not isinstance(item, Mapping):
            continue
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        status = item.get("status") or {}
        deployments.append(
            {
                "namespace": meta.get("namespace"),
                "name": meta.get("name"),
                "replicas": spec.get("replicas"),
                "ready_replicas": status.get("readyReplicas", 0),
                "available_replicas": status.get("availableReplicas", 0),
            }
        )
    return deployments


def parse_daemonsets(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    daemonsets: list[dict[str, Any]] = []
    for item in document.get("items") or []:
        if not isinstance(item, Mapping):
            continue
        meta = item.get("metadata") or {}
        status = item.get("status") or {}
        daemonsets.append(
            {
                "namespace": meta.get("namespace"),
                "name": meta.get("name"),
                "desired": status.get("desiredNumberScheduled", 0),
                "ready": status.get("numberReady", 0),
                "available": status.get("numberAvailable", 0),
                "updated": status.get("updatedNumberScheduled", 0),
            }
        )
    return daemonsets


def parse_endpoints(document: Mapping[str, Any]) -> dict[str, list[str]]:
    endpoints: dict[str, list[str]] = {}
    for item in document.get("items") or []:
        if not isinstance(item, Mapping):
            continue
        meta = item.get("metadata") or {}
        namespace = meta.get("namespace")
        name = meta.get("name")
        if not namespace or not name:
            continue
        addresses: list[str] = []
        for subset in item.get("subsets") or []:
            if not isinstance(subset, Mapping):
                continue
            for address in subset.get("addresses") or []:
                if not isinstance(address, Mapping):
                    continue
                ip = address.get("ip")
                if ip and ip not in addresses:
                    addresses.append(ip)
        endpoints[f"{namespace}/{name}"] = addresses
    return endpoints


def parse_networkpolicies(
    document: Mapping[str, Any], namespaces: Sequence[str] = TENANT_NAMESPACES
) -> dict[str, list[str]]:
    policies: dict[str, list[str]] = {namespace: [] for namespace in namespaces}
    for item in document.get("items") or []:
        if not isinstance(item, Mapping):
            continue
        meta = item.get("metadata") or {}
        namespace = meta.get("namespace")
        name = meta.get("name")
        if not namespace or not name:
            continue
        if namespace not in policies:
            # Only the tenant namespaces are part of the benchmark scope.
            continue
        policies[namespace].append(name)
    return {namespace: sorted(names) for namespace, names in policies.items()}


def parse_tracing_policies(document: Mapping[str, Any]) -> list[str]:
    names: list[str] = []
    for item in document.get("items") or []:
        if not isinstance(item, Mapping):
            continue
        name = (item.get("metadata") or {}).get("name")
        if name:
            names.append(str(name))
    return sorted(names)


def parse_helm_releases(document: Sequence[Mapping[str, Any]] | str) -> list[dict[str, Any]]:
    if isinstance(document, str):
        try:
            payload = json.loads(document or "[]")
        except json.JSONDecodeError as exc:
            raise ValueError(f"helm list output is not valid JSON: {exc}") from exc
    else:
        payload = document
    if payload is None:
        payload = []
    if not isinstance(payload, list):
        raise ValueError("helm list output must be a JSON array")
    releases: list[dict[str, Any]] = []
    for item in payload:
        if not isinstance(item, Mapping):
            continue
        releases.append(
            {
                "name": item.get("name"),
                "namespace": item.get("namespace"),
                "status": str(item.get("status") or "").lower(),
                "chart": item.get("chart"),
                "revision": str(item.get("revision") or ""),
            }
        )
    return releases


_CHRONY_SYSTEM_TIME_RE = re.compile(
    r"System\s+time\s*:\s*([0-9]+(?:\.[0-9]+)?)\s+seconds\s+(fast|slow)\s+of\s+NTP",
    re.IGNORECASE,
)


def parse_chrony_tracking(text: str) -> float:
    """Return the ``System time`` offset from ``chronyc tracking`` in ms.

    Positive values mean the node clock is fast of NTP time, negative values
    mean it is slow.
    """
    match = _CHRONY_SYSTEM_TIME_RE.search(text or "")
    if match is None:
        raise ChronyParseError("chronyc tracking output has no 'System time' line")
    offset_ms = float(match.group(1)) * 1000.0
    return offset_ms if match.group(2).lower() == "fast" else -offset_ms


def build_runtime_tool_health(
    state: Mapping[str, Any], tool: str
) -> dict[str, Any]:
    """Derive G6/G3 runtime-tool health from a structured cluster state."""
    if tool not in TOOL_DAEMONSETS:
        raise ValueError(f"unknown runtime tool: {tool!r}")
    namespace, daemonset_name = TOOL_DAEMONSETS[tool]
    daemonset = next(
        (
            item
            for item in state.get("daemonsets") or []
            if item.get("namespace") == namespace and item.get("name") == daemonset_name
        ),
        None,
    )
    if daemonset is None:
        return {"installed": False, "healthy": False, "errors": []}

    errors: list[str] = []
    desired = int(daemonset.get("desired") or 0)
    ready = int(daemonset.get("ready") or 0)
    if not (desired > 0 and ready == desired):
        errors.append(f"DaemonSet {namespace}/{daemonset_name} is not fully ready ({ready}/{desired})")

    pods = []
    for pod in state.get("pods") or []:
        if pod.get("namespace") != namespace:
            continue
        name = str(pod.get("name") or "")
        if name.startswith(f"{tool}-operator-"):
            # The Helm operator is supporting infrastructure, not a detection agent.
            continue
        labels = pod.get("labels") or {}
        label_match = labels.get("app.kubernetes.io/name") == tool
        name_match = name.startswith(f"{tool}-")
        if label_match or name_match:
            pods.append(pod)
    if not pods:
        errors.append(f"no {tool} pods found in namespace {namespace}")
    for pod in pods:
        name = pod.get("name")
        if pod.get("phase") != "Running":
            errors.append(f"pod {namespace}/{name} phase is {pod.get('phase')!r}")
        if not pod.get("ready"):
            errors.append(f"pod {namespace}/{name} is not Ready")
        for issue in pod.get("container_issues") or []:
            errors.append(f"pod {namespace}/{name}: {issue}")
    return {"installed": True, "healthy": not errors, "errors": errors}


def generator_status_is_idle(status: Mapping[str, Any] | None) -> bool:
    if not isinstance(status, Mapping):
        return False
    state = str(status.get("state") or "").strip().lower()
    if state:
        return state in ("idle", "stopped", "done", "completed")
    if "running" in status:
        return not bool(status.get("running"))
    return status.get("mode") in (None, "", "idle")


def generator_status_is_done(status: Mapping[str, Any] | None) -> bool:
    if not isinstance(status, Mapping):
        return False
    if status.get("done") is True:
        return True
    state = str(status.get("state") or "").strip().lower()
    return state in ("idle", "done", "completed", "stopped")


def extract_json_object(
    text: str, *, required_key: str | None = None
) -> dict[str, Any] | None:
    """Extract the first JSON object (optionally containing ``required_key``)."""
    if not text:
        return None
    decoder = json.JSONDecoder()
    index = 0
    length = len(text)
    while index < length:
        start = text.find("{", index)
        if start < 0:
            return None
        try:
            value, end = decoder.raw_decode(text, start)
        except json.JSONDecodeError:
            index = start + 1
            continue
        if isinstance(value, dict) and (required_key is None or required_key in value):
            return value
        index = max(end, start + 1)
    return None


def _rfc3339_seconds(epoch_ns: int) -> str:
    epoch_seconds = max(0.0, epoch_ns / 1_000_000_000.0)
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _format_number(value: float) -> str:
    if not math.isfinite(value):
        raise ValueError(f"value must be finite, got {value!r}")
    return f"{value:g}"


def fortio_job_name(run_id: str, window_id: str) -> str:
    """Return a deterministic, DNS-1123 compliant Job name (<= 63 chars)."""
    raw = f"fortio-{run_id}-{window_id}".lower()
    sanitized = re.sub(r"[^a-z0-9-]+", "-", raw)
    sanitized = re.sub(r"-+", "-", sanitized).strip("-") or "fortio"
    if len(sanitized) > 63:
        digest_source = raw.encode("utf-8")
        import hashlib

        suffix = hashlib.sha1(digest_source).hexdigest()[:8]
        sanitized = sanitized[:54].rstrip("-") + "-" + suffix
    return sanitized


def build_fortio_job_manifest(
    *,
    job_name: str,
    run_id: str,
    window_id: str,
    target_url: str,
    qps: float,
    connections: int,
    duration_seconds: float,
    image: str = DEFAULT_FORTIO_IMAGE,
    namespace: str = FORTIO_NAMESPACE,
    node: str = "worker-1",
) -> dict[str, Any]:
    """Build the per-window Fortio Job (protocol §2.1, §4.1)."""
    if qps <= 0:
        raise ValueError("qps must be positive")
    if connections < 1:
        raise ValueError("connections must be >= 1")
    if duration_seconds <= 0:
        raise ValueError("duration_seconds must be positive")
    labels_payload = f"{run_id}-{window_id}"
    args = [
        "load",
        "-json",
        "-",
        "-qps",
        _format_number(float(qps)),
        "-c",
        str(int(connections)),
        "-t",
        f"{_format_number(float(duration_seconds))}s",
        "-labels",
        labels_payload,
        target_url,
    ]
    labels = {
        "app": FORTIO_APP,
        "bench-run": _label_safe(run_id),
        "bench-window": _label_safe(window_id),
    }
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": job_name, "namespace": namespace, "labels": {"app": FORTIO_APP}},
        "spec": {
            "backoffLimit": 0,
            "activeDeadlineSeconds": int(math.ceil(duration_seconds)) + 120,
            "template": {
                "metadata": {"labels": labels},
                "spec": {
                    "restartPolicy": "Never",
                    "nodeSelector": {"kubernetes.io/hostname": node},
                    "containers": [
                        {
                            "name": FORTIO_CONTAINER,
                            "image": image,
                            "args": args,
                            "resources": {
                                "requests": {"cpu": "250m", "memory": "128Mi"},
                                "limits": {"cpu": "2", "memory": "1Gi"},
                            },
                        }
                    ],
                },
            },
        },
    }


def _label_safe(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(value)).strip("-._")
    if not cleaned:
        cleaned = "x"
    return cleaned[:63].rstrip("-._") or "x"


def _raw_container(pod_document: Mapping[str, Any], name: str | None = None) -> Mapping[str, Any] | None:
    containers = [
        container
        for container in ((pod_document.get("spec") or {}).get("containers") or [])
        if isinstance(container, Mapping)
    ]
    if name is not None:
        for container in containers:
            if container.get("name") == name:
                return container
    return containers[0] if containers else None


def _pod_cpu_limit(
    pod_document: Mapping[str, Any], container_name: str | None = None
) -> float | None:
    container = _raw_container(pod_document, container_name)
    if container is None:
        return None
    limits = ((container.get("resources") or {}).get("limits") or {})
    if not isinstance(limits, Mapping):
        return None
    return parse_cpu_quantity(limits.get("cpu"))


def _quiescence_differences(
    baseline: Mapping[str, Any] | None, current: Mapping[str, Any] | None
) -> list[str]:
    if not isinstance(baseline, Mapping) or not isinstance(current, Mapping):
        return []
    reasons: list[str] = []
    for key in sorted(set(baseline) & set(current)):
        base_value = baseline.get(key)
        current_value = current.get(key)
        if base_value is None or current_value is None:
            continue
        if "_cpu_cores_" in key:
            tolerance = QUIESCENCE_CPU_TOLERANCE_CORES
        elif "_memory_mib_" in key:
            tolerance = QUIESCENCE_MEMORY_TOLERANCE_MIB
        elif key.startswith(("node_cpu_pct_", "node_memory_pct_")):
            tolerance = QUIESCENCE_PERCENT_TOLERANCE
        else:
            continue
        try:
            base_number = float(base_value)
            current_number = float(current_value)
        except (TypeError, ValueError):
            continue
        if abs(current_number - base_number) > tolerance:
            reasons.append(
                f"{key} changed from {base_number:.3f} to {current_number:.3f} "
                f"(tolerance {tolerance:g})"
            )
    return reasons


# --------------------------------------------------------------------------
# cluster backend
# --------------------------------------------------------------------------
class ClusterBackend(Backend):
    """Kubernetes implementation of :class:`bench.runner.Backend`."""

    def __init__(
        self,
        design: Design,
        settings: ExperimentSettings,
        *,
        repo_root: Path | str = REPO_ROOT,
        command_runner: Any | None = None,
        prometheus: PrometheusClient | None = None,
        urlopen: Callable[..., Any] | None = None,
        kubectl: str = "kubectl",
        helm: str = "helm",
        ssh: str = "ssh",
        bash: str = "bash",
        generator_url: str | None = None,
        prometheus_url: str | None = None,
        fortio_image: str | None = None,
        ssh_user: str | None = None,
        ssh_options: Sequence[str] | None = None,
        clock: Callable[[], int] = time.time_ns,
        sleep: Callable[[float], None] = time.sleep,
        poll_interval: float = DEFAULT_POLL_INTERVAL_SECONDS,
        http_timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
    ) -> None:
        self.design = design
        self.settings = settings
        self.repo_root = Path(repo_root)
        self._runner = command_runner or SubprocessRunner()
        self._kubectl = kubectl
        self._helm = helm
        self._ssh = ssh
        self._bash = bash
        self._clock = clock
        self._sleep = sleep
        self._poll_interval = poll_interval
        self._http_timeout = http_timeout
        self._urlopen = urlopen or urllib.request.urlopen

        self.generator_url = (
            generator_url or os.environ.get("PROBE_GENERATOR_URL") or DEFAULT_GENERATOR_URL
        ).rstrip("/")
        resolved_prometheus_url = (
            prometheus_url or os.environ.get("PROMETHEUS_URL") or DEFAULT_PROMETHEUS_URL
        )
        self._prometheus = prometheus or PrometheusClient(
            resolved_prometheus_url,
            timeout=DEFAULT_PROMETHEUS_TIMEOUT_SECONDS,
            urlopen=urlopen,
        )
        self.fortio_image = (
            fortio_image or os.environ.get("FORTIO_IMAGE") or DEFAULT_FORTIO_IMAGE
        )
        self._ssh_user = ssh_user if ssh_user is not None else os.environ.get("CHRONY_SSH_USER")
        self._ssh_options = tuple(
            ssh_options if ssh_options is not None else ("-o", "BatchMode=yes", "-o", "ConnectTimeout=5")
        )
        self._quiescence_baseline: dict[str, Any] | None = None

    # -- low-level helpers ---------------------------------------------
    def _run(
        self,
        argv: Sequence[str],
        *,
        input_text: str | None = None,
        timeout: float | None = None,
    ) -> CommandResult:
        return self._runner.run(list(argv), input_text=input_text, timeout=timeout)

    def _script(self, name: str) -> str:
        return str(self.repo_root / "scripts" / name)

    def _kubectl_json(
        self,
        *args: str,
        timeout: float = 60.0,
        allow_failure: bool = False,
    ) -> dict[str, Any] | None:
        result = self._run([self._kubectl, *args, "-o", "json"], timeout=timeout)
        if not result.ok:
            if allow_failure:
                return None
            raise BackendError(
                f"kubectl {' '.join(args)} failed (exit {result.returncode}): "
                f"{_tail(result.stderr or result.stdout)}"
            )
        try:
            document = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise BackendError(f"kubectl {' '.join(args)} returned invalid JSON: {exc}") from exc
        if not isinstance(document, dict):
            raise BackendError(f"kubectl {' '.join(args)} returned a non-object JSON document")
        return document

    def _http_call(
        self,
        method: str,
        url: str,
        payload: Mapping[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> tuple[int | None, bytes]:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        effective_timeout = self._http_timeout if timeout is None else timeout
        try:
            with self._urlopen(request, timeout=effective_timeout) as response:
                status = getattr(response, "status", None)
                if status is None and hasattr(response, "getcode"):
                    status = response.getcode()
                raw = response.read()
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")[:300]
            except Exception:  # pragma: no cover - defensive
                pass
            raise BackendError(
                f"{method} {url} failed with HTTP {exc.code}: {detail}".rstrip(": ")
            ) from exc
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise BackendError(f"{method} {url} failed: {exc}") from exc
        if isinstance(status, int) and status >= 400:
            raise BackendError(f"{method} {url} failed with HTTP {status}")
        if raw is None:
            raw = b""
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        return status, raw

    def _http_json(
        self,
        method: str,
        url: str,
        payload: Mapping[str, Any] | None = None,
        *,
        timeout: float | None = None,
        allow_empty: bool = False,
    ) -> Any:
        _, raw = self._http_call(method, url, payload, timeout=timeout)
        text = raw.decode("utf-8", errors="replace")
        if not text.strip():
            if allow_empty:
                return {}
            raise BackendError(f"{method} {url} returned an empty response body")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise BackendError(f"{method} {url} returned invalid JSON: {exc}") from exc

    # -- generator HTTP API --------------------------------------------
    def _generator_endpoint(self, path: str) -> str:
        return f"{self.generator_url}{path}"

    def _generator_status(self) -> dict[str, Any]:
        status = self._http_json("GET", self._generator_endpoint("/status"), timeout=5.0)
        if not isinstance(status, dict):
            raise BackendError("probe-generator /status did not return a JSON object")
        return status

    def _generator_post(self, path: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        response = self._http_json(
            "POST",
            self._generator_endpoint(path),
            payload,
            timeout=10.0,
            allow_empty=True,
        )
        if isinstance(response, Mapping):
            status = str(response.get("status") or "").lower()
            if response.get("ok") is False or status in ("error", "busy", "rejected", "conflict"):
                raise BackendError(f"probe-generator {path} rejected the request: {response!r}")
            return dict(response)
        if response is None:
            return {}
        raise BackendError(f"probe-generator {path} returned an unexpected payload: {response!r}")

    def _generator_stop(self) -> None:
        self._generator_post("/stop", {})

    def _safe_stop_generator(self) -> None:
        try:
            self._generator_stop()
        except BackendError:
            pass

    def _generator_start_stream(self, spec: WindowSpec, window_id: str) -> None:
        self._generator_post(
            "/run",
            {
                "mode": "stream",
                "run_id": spec.run_id,
                "block_id": spec.block_id,
                "case_id": spec.case_id,
                "window_id": window_id,
                "topology": spec.topology,
                "rate": spec.event_rate_target,
            },
        )

    def _generator_start_validity(self, *, run_id: str, count: int, interval_s: float) -> None:
        self._generator_post(
            "/run",
            {
                "mode": "validity",
                "run_id": run_id,
                "count": int(count),
                "interval_s": float(interval_s),
            },
        )

    def _wait_generator_idle(self, *, timeout: float) -> None:
        deadline_ns = self._clock() + int(timeout * 1e9)
        while True:
            status = self._generator_status()
            if generator_status_is_idle(status):
                return
            if self._clock() >= deadline_ns:
                raise BackendError(
                    f"probe-generator did not return to idle within {timeout:g}s: {status!r}"
                )
            self._sleep(GENERATOR_POLL_SECONDS)

    def _wait_validity_done(self, *, timeout: float) -> dict[str, Any]:
        deadline_ns = self._clock() + int(timeout * 1e9)
        while True:
            status = self._generator_status()
            if generator_status_is_done(status):
                return status
            if self._clock() >= deadline_ns:
                raise BackendError(
                    f"probe-generator validity probes did not finish within {timeout:g}s: {status!r}"
                )
            self._sleep(GENERATOR_POLL_SECONDS)

    # -- preflight ------------------------------------------------------
    def preflight(self) -> dict[str, Any]:
        """Verify cluster, tools, generator and Prometheus are reachable."""
        result = self._run([self._kubectl, "get", "nodes", "-o", "json"], timeout=30.0)
        if not result.ok:
            raise BackendUnavailable(
                f"kubectl cannot reach a Kubernetes cluster: {_tail(result.stderr or result.stdout)}"
            )
        try:
            nodes_document = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise BackendUnavailable(f"kubectl get nodes returned invalid JSON: {exc}") from exc
        if not isinstance(nodes_document, dict):
            raise BackendUnavailable("kubectl get nodes returned a non-object JSON document")
        nodes = parse_nodes(nodes_document)
        if not nodes:
            raise BackendUnavailable("the Kubernetes cluster reports no nodes")

        helm_result = self._run([self._helm, "version", "--short"], timeout=30.0)
        if not helm_result.ok:
            raise BackendUnavailable(f"helm is not available: {_tail(helm_result.stderr or helm_result.stdout)}")

        ssh_result = self._run([self._ssh, "-V"], timeout=15.0)
        if not ssh_result.ok:
            raise BackendUnavailable(f"ssh is not available: {_tail(ssh_result.stderr or ssh_result.stdout)}")

        try:
            self._http_call("GET", self._generator_endpoint("/healthz"), timeout=5.0)
        except BackendError as exc:
            raise BackendUnavailable(f"probe-generator health check failed: {exc}") from exc
        try:
            self._prometheus.check()
        except PrometheusError as exc:
            raise BackendUnavailable(f"Prometheus health check failed: {exc}") from exc
        return {
            "cluster": True,
            "nodes": [node.get("name") for node in nodes],
            "helm": True,
            "ssh": True,
            "generator": True,
            "prometheus": True,
            "generator_url": self.generator_url,
            "prometheus_url": getattr(self._prometheus, "base_url", None),
        }

    # -- case reconcile & snapshot -------------------------------------
    def reconcile_case(self, case_id: str) -> None:
        self.design.case(case_id)  # unknown IDs are rejected before touching the cluster
        result = self._run(
            [self._bash, self._script("configure-case.sh"), case_id],
            timeout=900.0,
        )
        if not result.ok:
            raise BackendError(
                f"configure-case.sh {case_id} failed (exit {result.returncode}): "
                f"{_tail(result.stderr or result.stdout)}"
            )

    def collect_snapshot(
        self, out_dir: Path, *, run_id: str, case_id: str
    ) -> dict[str, Any]:
        self.design.case(case_id)
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        result = self._run(
            [
                self._bash,
                self._script("collect-snapshot.sh"),
                "--out",
                str(out_dir),
                "--run-id",
                run_id,
                "--case-id",
                case_id,
            ],
            timeout=600.0,
        )
        if not result.ok:
            raise BackendError(
                f"collect-snapshot.sh failed (exit {result.returncode}): "
                f"{_tail(result.stderr or result.stdout)}"
            )
        return self.observe_cluster_state()

    def _get_tracing_policies(self) -> list[str]:
        result = self._run(
            [self._kubectl, "get", TETRAGON_TRACING_POLICY_CRD, "-o", "json"],
            timeout=30.0,
        )
        if not result.ok:
            message = result.stderr or result.stdout
            if _MISSING_RESOURCE_RE.search(message or ""):
                return []
            raise BackendError(
                f"kubectl get {TETRAGON_TRACING_POLICY_CRD} failed "
                f"(exit {result.returncode}): {_tail(message)}"
            )
        try:
            document = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise BackendError(f"kubectl get {TETRAGON_TRACING_POLICY_CRD} returned invalid JSON: {exc}") from exc
        if not isinstance(document, dict):
            raise BackendError(f"kubectl get {TETRAGON_TRACING_POLICY_CRD} returned a non-object JSON document")
        return parse_tracing_policies(document)

    def observe_cluster_state(self) -> dict[str, Any]:
        nodes_document = self._kubectl_json("get", "nodes")
        pods_document = self._kubectl_json("get", "pods", "-A")
        deployments_document = self._kubectl_json("get", "deployments", "-A")
        daemonsets_document = self._kubectl_json("get", "daemonsets", "-A")
        endpoints_document = self._kubectl_json("get", "endpoints", "-A")
        policies_document = self._kubectl_json("get", "networkpolicy", "-A")
        tracing_policies = self._get_tracing_policies()
        helm_result = self._run([self._helm, "list", "-A", "-o", "json"], timeout=60.0)
        if not helm_result.ok:
            raise BackendError(
                f"helm list -A failed (exit {helm_result.returncode}): "
                f"{_tail(helm_result.stderr or helm_result.stdout)}"
            )
        try:
            helm_releases = parse_helm_releases(helm_result.stdout)
        except ValueError as exc:
            raise BackendError(str(exc)) from exc

        endpoints = parse_endpoints(endpoints_document or {})
        for namespace, service in EXPECTED_SERVICES:
            endpoints.setdefault(f"{namespace}/{service}", [])

        state: dict[str, Any] = {
            "captured_at_ns": self._clock(),
            "nodes": parse_nodes(nodes_document or {}),
            "pods": parse_pods(pods_document or {}),
            "deployments": parse_deployments(deployments_document or {}),
            "endpoints": endpoints,
            "daemonsets": parse_daemonsets(daemonsets_document or {}),
            "helm_releases": helm_releases,
            "tracing_policies": tracing_policies,
            "network_policies": parse_networkpolicies(policies_document or {}),
        }
        state["runtime_tools"] = {
            tool: build_runtime_tool_health(state, tool) for tool in ("falco", "tetragon")
        }
        return state

    # -- G2 connectivity ------------------------------------------------
    def run_connectivity_probes(self, case_id: str) -> dict[str, Any]:
        self.design.case(case_id)
        with tempfile.TemporaryDirectory(prefix="bench-g2-") as tmp:
            out_path = Path(tmp) / "g2.json"
            result = self._run(
                [
                    self._bash,
                    self._script("run-network-tests.sh"),
                    "--case-id",
                    case_id,
                    "--out",
                    str(out_path),
                ],
                timeout=180.0,
            )
            if not result.ok:
                raise BackendError(
                    f"run-network-tests.sh failed (exit {result.returncode}): "
                    f"{_tail(result.stderr or result.stdout)}"
                )
            if not out_path.is_file():
                raise BackendError(
                    f"run-network-tests.sh did not write G2 evidence to {out_path}"
                )
            try:
                payload = json.loads(out_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError(f"run-network-tests.sh wrote invalid JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise ValueError("run-network-tests.sh evidence must be a JSON object")
        return payload

    # -- generator log access & tool logs -------------------------------
    def _collect_generator_log(self, pod_name: str, filename: str) -> list[dict[str, Any]]:
        result = self._run(
            [
                self._kubectl,
                "exec",
                "-n",
                GENERATOR_NAMESPACE,
                pod_name,
                "--",
                "cat",
                f"{GENERATOR_LOG_DIR}/{filename}",
            ],
            timeout=60.0,
        )
        if not result.ok:
            raise BackendError(
                f"cannot read generator log {filename} from pod {pod_name}: "
                f"{_tail(result.stderr or result.stdout)}"
            )
        records: list[dict[str, Any]] = []
        for line_number, line in enumerate(result.stdout.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise BackendError(
                    f"generator log {filename}:{line_number} is not valid JSON: {exc}"
                ) from exc
            if not isinstance(record, dict):
                raise BackendError(
                    f"generator log {filename}:{line_number} is not a JSON object"
                )
            records.append(record)
        return records

    def _probe_generator_pod(self) -> dict[str, Any]:
        document = self._kubectl_json(
            "get", "pods", "-n", GENERATOR_NAMESPACE, "-l", f"app={GENERATOR_APP}"
        ) or {}
        raw_pods = [item for item in document.get("items") or [] if isinstance(item, Mapping)]
        parsed = parse_pods({"items": raw_pods})
        running = [
            (raw, pod)
            for raw, pod in zip(raw_pods, parsed)
            if pod.get("phase") == "Running"
        ]
        if len(running) != 1:
            raise BackendError(
                f"expected exactly one Running {GENERATOR_APP} pod in {GENERATOR_NAMESPACE}, "
                f"found {len(running)}"
            )
        raw_pod, pod = running[0]
        return {
            "name": pod.get("name"),
            "node": pod.get("node"),
            "pod_ip": pod.get("pod_ip"),
            "cpu_limit_cores": _pod_cpu_limit(raw_pod, GENERATOR_APP),
        }

    def _collect_tool_logs(self, tool: str, *, since_ns: int) -> list[str]:
        if tool not in TOOL_NAMESPACES:
            raise ValueError(f"unknown runtime tool: {tool!r}")
        namespace = TOOL_NAMESPACES[tool]
        selector = TOOL_SELECTORS[tool]
        document = self._kubectl_json(
            "get", "pods", "-n", namespace, "-l", selector, timeout=30.0
        ) or {}
        since = _rfc3339_seconds(since_ns)
        lines: list[str] = []
        for raw_pod in document.get("items") or []:
            if not isinstance(raw_pod, Mapping):
                continue
            meta = raw_pod.get("metadata") or {}
            pod_name = meta.get("name")
            if not pod_name:
                continue
            if str(pod_name).startswith(f"{tool}-operator-"):
                continue
            status = raw_pod.get("status") or {}
            if status.get("phase") not in (None, "Running"):
                continue
            containers = [
                container.get("name")
                for container in ((raw_pod.get("spec") or {}).get("containers") or [])
                if isinstance(container, Mapping) and container.get("name")
            ]
            for container in containers:
                result = self._run(
                    [
                        self._kubectl,
                        "logs",
                        "-n",
                        namespace,
                        str(pod_name),
                        "-c",
                        str(container),
                        f"--since-time={since}",
                        "--tail=-1",
                    ],
                    timeout=60.0,
                )
                if not result.ok:
                    raise BackendError(
                        f"cannot collect {tool} logs from {namespace}/{pod_name} "
                        f"container {container}: {_tail(result.stderr or result.stdout)}"
                    )
                for line in result.stdout.splitlines():
                    if line.strip():
                        lines.append(line)
        return lines

    # -- G3 validity probes ---------------------------------------------
    def run_validity_probes(
        self,
        case_id: str,
        *,
        run_id: str,
        count: int,
        interval_s: float,
    ) -> dict[str, Any]:
        case = self.design.case(case_id)
        if case.runtime == "none":
            raise ValueError(f"validity probes are not applicable to case {case_id!r}")
        generator_pod = self._probe_generator_pod()
        requested_at_ns = self._clock()
        try:
            self._generator_start_validity(run_id=run_id, count=count, interval_s=interval_s)
            timeout = max(30.0, float(count) * float(interval_s) + VALIDITY_GRACE_SECONDS)
            self._wait_validity_done(timeout=timeout)
        finally:
            self._safe_stop_generator()
        self._wait_generator_idle(timeout=GENERATOR_IDLE_TIMEOUT_SECONDS)

        records = self._collect_generator_log(
            str(generator_pod["name"]), f"validity-{run_id}.jsonl"
        )

        state = self.observe_cluster_state()
        health = (state.get("runtime_tools") or {}).get(case.runtime) or {}
        tool_healthy = bool(health.get("healthy"))
        tool_errors = list(health.get("errors") or [])
        tool_events: list[str] = []
        try:
            tool_events = self._collect_tool_logs(
                case.runtime, since_ns=requested_at_ns - 5_000_000_000
            )
        except BackendError as exc:
            tool_healthy = False
            tool_errors.append(str(exc))
        return {
            "tool": case.runtime,
            "tool_healthy": tool_healthy,
            "tool_errors": tool_errors,
            "emitted": records,
            "tool_events": tool_events,
        }

    # -- Fortio Job lifecycle -------------------------------------------
    def _start_fortio_job(
        self, spec: WindowSpec, *, window_id: str, duration_seconds: float
    ) -> str:
        job_name = fortio_job_name(spec.run_id, window_id)
        manifest = build_fortio_job_manifest(
            job_name=job_name,
            run_id=spec.run_id,
            window_id=window_id,
            target_url=spec.target_url,
            qps=spec.qps_target,
            connections=spec.connections,
            duration_seconds=duration_seconds,
            image=self.fortio_image,
        )
        result = self._run(
            [self._kubectl, "apply", "-f", "-"],
            input_text=json.dumps(manifest),
            timeout=60.0,
        )
        if not result.ok:
            raise BackendError(
                f"cannot create Fortio Job {job_name}: {_tail(result.stderr or result.stdout)}"
            )
        return job_name

    def _get_job(self, job_name: str) -> dict[str, Any] | None:
        result = self._run(
            [self._kubectl, "get", "job", job_name, "-n", FORTIO_NAMESPACE, "-o", "json"],
            timeout=30.0,
        )
        if not result.ok:
            message = result.stderr or result.stdout
            if _MISSING_RESOURCE_RE.search(message or ""):
                return None
            raise BackendError(
                f"kubectl get job {job_name} failed (exit {result.returncode}): {_tail(message)}"
            )
        try:
            document = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise BackendError(f"kubectl get job {job_name} returned invalid JSON: {exc}") from exc
        if not isinstance(document, dict):
            raise BackendError(f"kubectl get job {job_name} returned a non-object JSON document")
        return document

    @staticmethod
    def _job_state(job: Mapping[str, Any]) -> str:
        status = job.get("status") or {}
        conditions = [c for c in status.get("conditions") or [] if isinstance(c, Mapping)]
        for condition in conditions:
            if condition.get("type") == "Complete" and condition.get("status") == "True":
                return "complete"
            if condition.get("type") == "Failed" and condition.get("status") == "True":
                return "failed"
        if int(status.get("succeeded") or 0) >= 1:
            return "complete"
        if int(status.get("failed") or 0) >= 1:
            return "failed"
        return "running"

    def _job_pods(self, job_name: str) -> tuple[list[Mapping[str, Any]], list[dict[str, Any]]]:
        document = self._kubectl_json(
            "get", "pods", "-n", FORTIO_NAMESPACE, "-l", f"job-name={job_name}", timeout=30.0
        ) or {}
        raw_pods = [item for item in document.get("items") or [] if isinstance(item, Mapping)]
        return raw_pods, parse_pods({"items": raw_pods})

    def _wait_for_job_pod(self, job_name: str, *, timeout: float) -> dict[str, Any]:
        deadline_ns = self._clock() + int(timeout * 1e9)
        while True:
            raw_pods, pods = self._job_pods(job_name)
            for raw, pod in zip(raw_pods, pods):
                if pod.get("phase") == "Running":
                    return {
                        "name": pod.get("name"),
                        "node": pod.get("node"),
                        "pod_ip": pod.get("pod_ip"),
                        "cpu_limit_cores": _pod_cpu_limit(raw, FORTIO_CONTAINER),
                    }
            job = self._get_job(job_name)
            if job is not None and self._job_state(job) == "failed":
                raise BackendError(f"Fortio Job {job_name} failed before its pod started running")
            if self._clock() >= deadline_ns:
                raise BackendError(
                    f"Fortio Job {job_name} pod did not reach Running within {timeout:g}s"
                )
            self._sleep(self._poll_interval)

    def _wait_for_job_finish(self, job_name: str, *, timeout: float) -> str:
        deadline_ns = self._clock() + int(timeout * 1e9)
        while True:
            job = self._get_job(job_name)
            if job is None:
                raise BackendError(f"Fortio Job {job_name} disappeared while waiting for completion")
            state = self._job_state(job)
            if state in ("complete", "failed"):
                return state
            if self._clock() >= deadline_ns:
                raise BackendError(
                    f"Fortio Job {job_name} did not finish within {timeout:g}s"
                )
            self._sleep(self._poll_interval)

    def _collect_fortio_logs(self, pod_name: str) -> str:
        result = self._run(
            [
                self._kubectl,
                "logs",
                "-n",
                FORTIO_NAMESPACE,
                pod_name,
                "-c",
                FORTIO_CONTAINER,
                "--tail=-1",
            ],
            timeout=60.0,
        )
        if not result.ok:
            raise BackendError(
                f"cannot read Fortio logs from pod {pod_name}: "
                f"{_tail(result.stderr or result.stdout)}"
            )
        return result.stdout

    def _finish_fortio_job(
        self, job_name: str, pod_info: Mapping[str, Any], job_state: str
    ) -> tuple[dict[str, Any] | None, str | None]:
        logs = self._collect_fortio_logs(str(pod_info["name"]))
        document = extract_json_object(logs, required_key="DurationHistogram")
        if document is None:
            return None, f"Fortio Job {job_name} ended {job_state} without a JSON result"
        return document, None

    def _delete_job(self, job_name: str) -> None:
        result = self._run(
            [
                self._kubectl,
                "delete",
                "job",
                job_name,
                "-n",
                FORTIO_NAMESPACE,
                "--ignore-not-found=true",
                "--wait=true",
                "--timeout=60s",
            ],
            timeout=90.0,
        )
        if not result.ok:
            raise BackendError(
                f"cannot delete Fortio Job {job_name}: {_tail(result.stderr or result.stdout)}"
            )

    def _safe_delete_job(self, job_name: str) -> None:
        try:
            self._delete_job(job_name)
        except BackendError:
            pass

    def _safe_job_log_tail(self, job_name: str) -> str:
        try:
            _, pods = self._job_pods(job_name)
            for pod in pods:
                if pod.get("name"):
                    result = self._run(
                        [
                            self._kubectl,
                            "logs",
                            "-n",
                            FORTIO_NAMESPACE,
                            str(pod["name"]),
                            "-c",
                            FORTIO_CONTAINER,
                            "--tail=20",
                        ],
                        timeout=30.0,
                    )
                    if result.ok and (result.stdout or result.stderr):
                        return _tail(result.stdout or result.stderr)
        except Exception:
            pass
        return "no logs"

    # -- chrony, Prometheus ---------------------------------------------
    def _collect_chrony(self) -> dict[str, float | None]:
        offsets: dict[str, float | None] = {}
        for node in ORCHESTRATOR_NODES:
            target = f"{self._ssh_user}@{node}" if self._ssh_user else node
            argv = [self._ssh, *self._ssh_options, target, "chronyc tracking"]
            try:
                result = self._run(argv, timeout=20.0)
            except BackendError:
                offsets[node] = None
                continue
            if not result.ok:
                offsets[node] = None
                continue
            try:
                offsets[node] = parse_chrony_tracking(result.stdout)
            except ChronyParseError:
                offsets[node] = None
        return offsets

    def _prom_scalar(self, expression: str, *, at: float | None = None) -> float | None:
        try:
            return self._prometheus.query_scalar(expression, at=at)
        except PrometheusError as exc:
            raise BackendError(f"Prometheus query failed: {exc}") from exc

    def _collect_metrics(self, at_epoch: float, window_seconds: float) -> dict[str, Any]:
        queries = build_window_metric_queries(window_seconds)
        return {
            key: self._prom_scalar(expression, at=at_epoch)
            for key, expression in queries.items()
        }

    def _collect_supporting_metrics(
        self, at_epoch: float, window_seconds: float
    ) -> dict[str, Any]:
        """Stability-only metrics (node steal, monitor stack, control plane)."""
        queries = build_supporting_metric_queries(window_seconds)
        return {
            key: self._prom_scalar(expression, at=at_epoch)
            for key, expression in queries.items()
        }

    def _sample_stabilization_metrics(self) -> dict[str, float | None]:
        at_epoch = self._clock() / 1_000_000_000.0
        samples: dict[str, float | None] = {}
        for key, expression in build_instant_stabilization_queries().items():
            samples[key] = self._prom_scalar(expression, at=at_epoch)
        return samples

    def _collect_headroom(
        self,
        fortio_pod: Mapping[str, Any],
        generator_pod: Mapping[str, Any],
        at_epoch: float,
        window_seconds: float,
    ) -> dict[str, Any]:
        fortio_name = str(fortio_pod["name"])
        generator_name = str(generator_pod["name"])
        fortio_cpu = self._prom_scalar(
            container_cpu_query(
                pod=fortio_name,
                namespace=FORTIO_NAMESPACE,
                window_seconds=window_seconds,
            ),
            at=at_epoch,
        )
        generator_cpu = self._prom_scalar(
            container_cpu_query(
                pod=generator_name,
                namespace=GENERATOR_NAMESPACE,
                window_seconds=window_seconds,
            ),
            at=at_epoch,
        )
        throttled_raw = self._prom_scalar(
            container_throttled_periods_query(
                pod=fortio_name,
                namespace=FORTIO_NAMESPACE,
                window_seconds=window_seconds,
            ),
            at=at_epoch,
        )
        throttled = (
            None
            if throttled_raw is None
            else int(math.ceil(max(float(throttled_raw), 0.0) - 1e-6))
        )
        return {
            "fortio_cpu_cores": fortio_cpu,
            "fortio_cpu_limit_cores": fortio_pod.get("cpu_limit_cores"),
            "fortio_throttled_periods": throttled,
            "generator_cpu_cores": generator_cpu,
            "generator_cpu_limit_cores": generator_pod.get("cpu_limit_cores"),
        }

    # -- window execution -----------------------------------------------
    def run_window(self, spec: WindowSpec, window_path: Path) -> dict[str, Any]:
        window_path = Path(window_path)
        window_path.mkdir(parents=True, exist_ok=True)
        case = self.design.case(spec.case_id)
        generator_pod = self._probe_generator_pod()
        try:
            self._quiescence_baseline = self._sample_stabilization_metrics()
        except BackendError:
            self._quiescence_baseline = None

        warmup_job: str | None = None
        measurement_job: str | None = None
        try:
            # ---- warm-up (data discarded) ----------------------------
            warmup_window_id = f"{spec.window_id}-warmup"
            warmup_job = self._start_fortio_job(
                spec, window_id=warmup_window_id, duration_seconds=spec.warmup_seconds
            )
            self._wait_for_job_pod(warmup_job, timeout=POD_START_TIMEOUT_SECONDS)
            self._generator_start_stream(spec, warmup_window_id)
            self._sleep(spec.warmup_seconds)
            self._generator_stop()
            self._wait_generator_idle(timeout=GENERATOR_IDLE_TIMEOUT_SECONDS)
            warmup_state = self._wait_for_job_finish(warmup_job, timeout=JOB_GRACE_SECONDS)
            if warmup_state != "complete":
                detail = self._safe_job_log_tail(warmup_job)
                raise BackendError(
                    f"warm-up Fortio Job {warmup_job} ended {warmup_state}: {detail}"
                )
            self._delete_job(warmup_job)
            warmup_job = None
            warmup_evidence: dict[str, Any] = {
                "ok": True,
                "duration_s": spec.warmup_seconds,
                "window_id": warmup_window_id,
            }

            # ---- measurement -----------------------------------------
            measurement_job_name = self._start_fortio_job(
                spec, window_id=spec.window_id, duration_seconds=spec.measurement_seconds
            )
            measurement_job = measurement_job_name
            fortio_pod = self._wait_for_job_pod(
                measurement_job_name, timeout=POD_START_TIMEOUT_SECONDS
            )
            chrony_start = self._collect_chrony()
            started_at_ns = self._clock()
            self._generator_start_stream(spec, spec.window_id)
            self._sleep(spec.measurement_seconds)
            self._generator_stop()
            self._wait_generator_idle(timeout=GENERATOR_IDLE_TIMEOUT_SECONDS)
            if DETECTION_SETTLE_SECONDS > 0:
                self._sleep(DETECTION_SETTLE_SECONDS)
            ended_at_ns = self._clock()
            chrony_end = self._collect_chrony()

            job_state = self._wait_for_job_finish(measurement_job_name, timeout=JOB_GRACE_SECONDS)
            fortio_document, fortio_error = self._finish_fortio_job(
                measurement_job_name, fortio_pod, job_state
            )
            self._delete_job(measurement_job_name)
            measurement_job = None
            fortio_pod_evidence = {
                "name": fortio_pod.get("name"),
                "node": fortio_pod.get("node"),
                "pod_ip": fortio_pod.get("pod_ip"),
                "cpu_limit_cores": fortio_pod.get("cpu_limit_cores"),
                "job": measurement_job_name,
            }

            generator_records = self._collect_generator_log(
                str(generator_pod["name"]),
                f"stream-{spec.run_id}-{spec.window_id}.jsonl",
            )
            tool_events: list[str] = []
            if case.runtime in TOOL_NAMESPACES:
                tool_events = self._collect_tool_logs(
                    case.runtime, since_ns=started_at_ns - 5_000_000_000
                )

            if PROMETHEUS_INGEST_WAIT_SECONDS > 0:
                self._sleep(PROMETHEUS_INGEST_WAIT_SECONDS)
            metric_at = (started_at_ns + int(round(spec.measurement_seconds * 1e9))) / 1_000_000_000.0
            metrics = self._collect_metrics(metric_at, spec.measurement_seconds)
            headroom = self._collect_headroom(
                fortio_pod, generator_pod, metric_at, spec.measurement_seconds
            )
            supporting_metrics = self._collect_supporting_metrics(
                metric_at, spec.measurement_seconds
            )

            return {
                "started_at_ns": started_at_ns,
                "ended_at_ns": ended_at_ns,
                "warmup": warmup_evidence,
                "fortio_document": fortio_document,
                "fortio_error": fortio_error,
                "fortio_pod": fortio_pod_evidence,
                "generator_records": generator_records,
                "tool_events": tool_events,
                "chrony": {"start": chrony_start, "end": chrony_end},
                "headroom": headroom,
                "metrics": metrics,
                "supporting_metrics": supporting_metrics,
                "metrics_at_epoch": metric_at,
            }
        finally:
            self._safe_stop_generator()
            if warmup_job is not None:
                self._safe_delete_job(warmup_job)
            if measurement_job is not None:
                self._safe_delete_job(measurement_job)

    # -- quiescence & cool-down -----------------------------------------
    def _active_fortio_jobs(self) -> list[str]:
        document = self._kubectl_json(
            "get", "jobs", "-n", FORTIO_NAMESPACE, "-l", f"app={FORTIO_APP}", timeout=30.0
        ) or {}
        names: list[str] = []
        for item in document.get("items") or []:
            if isinstance(item, Mapping):
                name = (item.get("metadata") or {}).get("name")
                if name:
                    names.append(str(name))
        return sorted(names)

    def wait_quiescence(
        self, *, quiescence_seconds: float, max_wait_seconds: float
    ) -> dict[str, Any]:
        start_ns = self._clock()
        deadline_ns = start_ns + int(max_wait_seconds * 1e9)
        if quiescence_seconds > 0:
            self._sleep(quiescence_seconds)
        baseline = self._quiescence_baseline
        if not isinstance(baseline, Mapping) or not baseline:
            # Missing baseline evidence is a failure, never a pass.
            return {
                "stabilized": False,
                "reason": "pre-window stabilization metrics baseline was not recorded",
                "waited_seconds": max(0.0, (self._clock() - start_ns) / 1_000_000_000.0),
                "metrics_checked": False,
                "baseline": baseline,
                "observed": {},
            }
        reasons: list[str] = []
        observed: dict[str, Any] = {}
        while True:
            status = self._generator_status()
            generator_idle = generator_status_is_idle(status)
            if not generator_idle:
                self._safe_stop_generator()
            jobs = self._active_fortio_jobs()
            current = self._sample_stabilization_metrics()
            reasons = []
            if not generator_idle:
                reasons.append("probe-generator is not idle")
            if jobs:
                reasons.append(f"Fortio Jobs still present: {', '.join(jobs)}")
            reasons.extend(_quiescence_differences(baseline, current))
            observed = {
                "generator_idle": generator_idle,
                "generator_status": status,
                "active_fortio_jobs": jobs,
                "metrics": current,
            }
            now_ns = self._clock()
            waited_seconds = max(0.0, (now_ns - start_ns) / 1_000_000_000.0)
            if not reasons:
                return {
                    "stabilized": True,
                    "reason": None,
                    "waited_seconds": waited_seconds,
                    "metrics_checked": bool(baseline),
                    "baseline": baseline,
                    "observed": observed,
                }
            if now_ns >= deadline_ns:
                return {
                    "stabilized": False,
                    "reason": "; ".join(reasons),
                    "waited_seconds": waited_seconds,
                    "metrics_checked": bool(baseline),
                    "baseline": baseline,
                    "observed": observed,
                }
            remaining_s = max(0.0, (deadline_ns - now_ns) / 1_000_000_000.0)
            self._sleep(min(QUIESCENCE_POLL_SECONDS, remaining_s))

    def cooldown(self, seconds: float) -> None:
        if seconds > 0:
            self._sleep(seconds)
        status = self._generator_status()
        if not generator_status_is_idle(status):
            self._generator_stop()
            self._wait_generator_idle(timeout=GENERATOR_IDLE_TIMEOUT_SECONDS)

    def close(self) -> None:
        return None


__all__: Sequence[str] = (
    "BackendUnavailable",
    "ChronyParseError",
    "ClusterBackend",
    "CommandResult",
    "DEFAULT_FORTIO_IMAGE",
    "DEFAULT_GENERATOR_URL",
    "DEFAULT_PROMETHEUS_URL",
    "FORTIO_APP",
    "FORTIO_CONTAINER",
    "FORTIO_NAMESPACE",
    "GENERATOR_APP",
    "GENERATOR_LOG_DIR",
    "GENERATOR_NAMESPACE",
    "SubprocessRunner",
    "build_fortio_job_manifest",
    "build_runtime_tool_health",
    "extract_json_object",
    "fortio_job_name",
    "generator_status_is_done",
    "generator_status_is_idle",
    "parse_chrony_tracking",
    "parse_cpu_quantity",
    "parse_daemonsets",
    "parse_deployments",
    "parse_endpoints",
    "parse_helm_releases",
    "parse_networkpolicies",
    "parse_nodes",
    "parse_pods",
    "parse_tracing_policies",
)
