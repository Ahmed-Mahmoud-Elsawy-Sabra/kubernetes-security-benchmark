"""Minimal Prometheus HTTP API client and PromQL query builders (protocol §11.2).

The orchestrator only needs instant queries (``/api/v1/query``) that evaluate
window averages or instant samples. PromQL strings built here are *candidate*
queries for the pilot: the protocol marks the selectors, scrape interval, and
exact PromQL as items frozen in pre-registration v1.

cAdvisor metrics carry the ``namespace``, ``pod`` and ``container`` labels but
not arbitrary Kubernetes pod labels (such as ``app.kubernetes.io/name``), so
agent queries select pods by their well-known name prefixes and exclude
operator/control-plane deployments explicitly.

Besides the ten window queries (agents and workers), the module builds eight
supporting stability queries (node CPU steal, monitor-stack usage in namespace
``monitoring`` and control-plane pods in ``kube-system``). Supporting metrics
are recorded for stability only and are never attributed to a security tool.
"""

from __future__ import annotations

import json
import math
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Mapping, Sequence

DEFAULT_TIMEOUT_SECONDS = 15.0


class PrometheusError(RuntimeError):
    """Raised when Prometheus is unreachable or returns an unusable response."""


def format_seconds(window_seconds: float) -> str:
    """Format a PromQL range in whole seconds (at least 1s)."""
    if not math.isfinite(window_seconds) or window_seconds <= 0:
        raise ValueError(f"window_seconds must be positive, got {window_seconds!r}")
    return f"{max(1, int(math.ceil(window_seconds)))}s"


def _label_value(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("label value must be a non-empty string")
    if any(ch in value for ch in ('"', "\\", "\n", "\r")):
        raise ValueError(f"unsafe PromQL label value: {value!r}")
    return value


# --------------------------------------------------------------------------
# HTTP client
# --------------------------------------------------------------------------
class PrometheusClient:
    """Instant-query client for the Prometheus HTTP API."""

    def __init__(
        self,
        base_url: str = "http://cp-1:9090",
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        urlopen: Callable[..., Any] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._urlopen = urlopen or urllib.request.urlopen

    def query(self, expression: str, *, at: float | None = None) -> list[dict[str, Any]]:
        """Run an instant query and return the raw ``data.result`` samples."""
        if not isinstance(expression, str) or not expression.strip():
            raise ValueError("PromQL expression must be a non-empty string")
        params: dict[str, str] = {"query": expression}
        if at is not None:
            if not math.isfinite(at):
                raise ValueError(f"query time must be finite, got {at!r}")
            params["time"] = f"{at:.3f}"
        url = f"{self.base_url}/api/v1/query?{urllib.parse.urlencode(params)}"
        try:
            with self._urlopen(url, timeout=self.timeout) as response:
                status = getattr(response, "status", None)
                if status is None and hasattr(response, "getcode"):
                    status = response.getcode()
                if isinstance(status, int) and status >= 400:
                    raise PrometheusError(f"Prometheus query failed with HTTP {status}")
                raw = response.read()
        except PrometheusError:
            raise
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")[:300]
            except Exception:  # pragma: no cover - defensive
                pass
            raise PrometheusError(
                f"Prometheus query failed with HTTP {exc.code}: {detail}".rstrip(": ")
            ) from exc
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise PrometheusError(f"Prometheus is unreachable at {self.base_url}: {exc}") from exc

        text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise PrometheusError(f"Prometheus returned invalid JSON: {exc}") from exc
        if not isinstance(payload, Mapping):
            raise PrometheusError("Prometheus response root is not a JSON object")
        if payload.get("status") != "success":
            error = payload.get("error") or payload.get("errorType") or "unknown error"
            raise PrometheusError(f"Prometheus query error: {error}")
        data = payload.get("data")
        if not isinstance(data, Mapping):
            raise PrometheusError("Prometheus response has no data object")
        result = data.get("result")
        if not isinstance(result, list):
            raise PrometheusError("Prometheus response data.result is not a list")
        return [sample for sample in result if isinstance(sample, dict)]

    def query_scalar(self, expression: str, *, at: float | None = None) -> float | None:
        """Return the single numeric sample of a query, or ``None`` if empty.

        An empty result is not an HTTP error: callers record ``None`` as
        missing evidence and the corresponding gate fails. Multiple samples
        mean the PromQL expression is not scalar, which is a query bug and
        raises :class:`PrometheusError`.
        """
        result = self.query(expression, at=at)
        if not result:
            return None
        values: list[float] = []
        for sample in result:
            value = sample.get("value")
            if not isinstance(value, (list, tuple)) or len(value) != 2:
                raise PrometheusError(f"query returned no scalar value: {sample!r}")
            try:
                number = float(value[1])
            except (TypeError, ValueError) as exc:
                raise PrometheusError(f"query value is not numeric: {value[1]!r}") from exc
            if not math.isfinite(number):
                raise PrometheusError(f"query value is not finite: {value[1]!r}")
            values.append(number)
        if len(values) != 1:
            raise PrometheusError(
                f"expected a single-sample PromQL result, got {len(values)} samples; "
                "wrap the expression in an aggregation such as sum() or avg()"
            )
        return values[0]

    def check(self) -> None:
        """Raise :class:`PrometheusError` unless the query API answers."""
        value = self.query_scalar("vector(1)")
        if value != 1.0:
            raise PrometheusError(f"Prometheus sanity query returned {value!r}, expected 1")


# --------------------------------------------------------------------------
# selectors
# --------------------------------------------------------------------------
# Candidate cAdvisor selectors (protocol §11.2). The operator Deployments are
# excluded explicitly with negative regexes because RE2 has no lookahead.
AGENT_SELECTORS: dict[str, str] = {
    "falco": 'namespace="falco", pod=~"falco-.*", pod!~"falco-operator-.*", container!="", container!="POD"',
    "tetragon": (
        'namespace="kube-system", pod=~"tetragon-.*", '
        'pod!~"tetragon-operator-.*", container!="", container!="POD"'
    ),
    "cilium": (
        'namespace="kube-system", pod=~"cilium-.*", '
        'pod!~"cilium-operator-.*", container!="", container!="POD"'
    ),
}

AGENT_NAMES: tuple[str, ...] = tuple(AGENT_SELECTORS)
WORKER_NODES: tuple[str, ...] = ("worker-1", "worker-2")

# Candidate selectors for stability-only supporting metrics (protocol §11.2).
MONITOR_NAMESPACE = "monitoring"
MONITOR_COMPONENTS: dict[str, str] = {
    "prometheus": "prometheus-.*",
    "node_exporter": "node-exporter-.*",
}
CONTROL_PLANE_NAMESPACE = "kube-system"
CONTROL_PLANE_POD_REGEX = (
    "kube-apiserver-.*|etcd-.*|kube-controller-manager-.*|kube-scheduler-.*"
)


def _agent_selector(tool: str) -> str:
    try:
        return AGENT_SELECTORS[tool]
    except KeyError as exc:
        raise ValueError(f"unknown runtime tool: {tool!r}") from exc


def _node_instance_regex(node: str) -> str:
    name = _label_value(node)
    return f"{name}(:.*)?"


def _pod_regex_selector(namespace: str, pod_regex: str) -> str:
    namespace = _label_value(namespace)
    pod_regex = _label_value(pod_regex)
    return (
        f'namespace="{namespace}", pod=~"{pod_regex}", '
        'container!="", container!="POD"'
    )


def _pod_regex_cpu_query(namespace: str, pod_regex: str, window_seconds: float) -> str:
    selector = _pod_regex_selector(namespace, pod_regex)
    inner = f"sum(rate(container_cpu_usage_seconds_total{{{selector}}}[1m]))"
    return f"avg_over_time(({inner})[{format_seconds(window_seconds)}:1s])"


def _pod_regex_memory_query(namespace: str, pod_regex: str, window_seconds: float) -> str:
    selector = _pod_regex_selector(namespace, pod_regex)
    inner = f"sum(container_memory_working_set_bytes{{{selector}}})"
    return f"avg_over_time(({inner})[{format_seconds(window_seconds)}:1s]) / 1048576"


def container_cpu_query(
    *,
    pod: str,
    namespace: str,
    window_seconds: float,
    container: str | None = None,
) -> str:
    """Average container CPU usage rate (cores) over the window."""
    pod = _label_value(pod)
    namespace = _label_value(namespace)
    selector = f'namespace="{namespace}", pod="{pod}", container!="", container!="POD"'
    if container is not None:
        selector = (
            f'namespace="{namespace}", pod="{pod}", '
            f'container="{_label_value(container)}"'
        )
    inner = f"sum(rate(container_cpu_usage_seconds_total{{{selector}}}[1m]))"
    return f"avg_over_time(({inner})[{format_seconds(window_seconds)}:1s])"


def container_throttled_periods_query(
    *,
    pod: str,
    namespace: str,
    window_seconds: float,
    container: str | None = None,
) -> str:
    """Total CPU CFS throttled periods during the window."""
    pod = _label_value(pod)
    namespace = _label_value(namespace)
    selector = f'namespace="{namespace}", pod="{pod}", container!="", container!="POD"'
    if container is not None:
        selector = (
            f'namespace="{namespace}", pod="{pod}", '
            f'container="{_label_value(container)}"'
        )
    return (
        f"sum(increase(container_cpu_cfs_throttled_periods_total"
        f"{{{selector}}}[{format_seconds(window_seconds)}]))"
    )


def agent_cpu_query(tool: str, window_seconds: float) -> str:
    """Time-average CPU usage (cores) of a security agent over the window."""
    inner = f"sum(rate(container_cpu_usage_seconds_total{{{_agent_selector(tool)}}}[1m]))"
    return f"avg_over_time(({inner})[{format_seconds(window_seconds)}:1s])"


def agent_memory_query(tool: str, window_seconds: float) -> str:
    """Time-average working set (MiB) of a security agent over the window."""
    inner = f"sum(container_memory_working_set_bytes{{{_agent_selector(tool)}}})"
    return (
        f"avg_over_time(({inner})[{format_seconds(window_seconds)}:1s]) / 1048576"
    )


def node_cpu_query(node: str, window_seconds: float) -> str:
    """Node CPU utilization percentage over the window (0-100)."""
    regex = _node_instance_regex(node)
    inner = (
        f"avg(rate(node_cpu_seconds_total{{instance=~\"{regex}\", mode=\"idle\"}}[1m]))"
    )
    return f"100 * (1 - avg_over_time(({inner})[{format_seconds(window_seconds)}:1s]))"


def node_memory_query(node: str, window_seconds: float) -> str:
    """Node memory utilization percentage over the window (0-100)."""
    regex = _node_instance_regex(node)
    ratio = (
        f"node_memory_MemAvailable_bytes{{instance=~\"{regex}\"}}"
        f" / node_memory_MemTotal_bytes{{instance=~\"{regex}\"}}"
    )
    return f"100 * (1 - avg_over_time(({ratio})[{format_seconds(window_seconds)}:1s]))"


def node_cpu_steal_query(node: str, window_seconds: float) -> str:
    """Time-average CPU steal percentage of a node over the window (0-100)."""
    regex = _node_instance_regex(node)
    inner = (
        f"avg(rate(node_cpu_seconds_total{{instance=~\"{regex}\", mode=\"steal\"}}[1m]))"
    )
    return f"100 * avg_over_time(({inner})[{format_seconds(window_seconds)}:1s])"


def _monitor_pod_regex(component: str) -> str:
    try:
        return MONITOR_COMPONENTS[component]
    except KeyError as exc:
        raise ValueError(f"unknown monitoring component: {component!r}") from exc


def monitor_cpu_query(component: str, window_seconds: float) -> str:
    """Time-average CPU usage (cores) of a monitor-stack component."""
    return _pod_regex_cpu_query(
        MONITOR_NAMESPACE, _monitor_pod_regex(component), window_seconds
    )


def monitor_memory_query(component: str, window_seconds: float) -> str:
    """Time-average working set (MiB) of a monitor-stack component."""
    return _pod_regex_memory_query(
        MONITOR_NAMESPACE, _monitor_pod_regex(component), window_seconds
    )


def control_plane_cpu_query(window_seconds: float) -> str:
    """Time-average CPU usage (cores) of control-plane pods (stability only)."""
    return _pod_regex_cpu_query(
        CONTROL_PLANE_NAMESPACE, CONTROL_PLANE_POD_REGEX, window_seconds
    )


def control_plane_memory_query(window_seconds: float) -> str:
    """Time-average working set (MiB) of control-plane pods (stability only)."""
    return _pod_regex_memory_query(
        CONTROL_PLANE_NAMESPACE, CONTROL_PLANE_POD_REGEX, window_seconds
    )


def agent_cpu_instant_query(tool: str) -> str:
    """Instant CPU rate (cores) of a security agent, used for quiescence checks."""
    return f"sum(rate(container_cpu_usage_seconds_total{{{_agent_selector(tool)}}}[30s]))"


def agent_memory_instant_query(tool: str) -> str:
    """Instant working set (MiB) of a security agent."""
    inner = f"sum(container_memory_working_set_bytes{{{_agent_selector(tool)}}})"
    return f"({inner}) / 1048576"


def node_cpu_instant_query(node: str) -> str:
    """Instant node CPU utilization percentage (0-100)."""
    regex = _node_instance_regex(node)
    return (
        f'100 * (1 - avg(rate(node_cpu_seconds_total'
        f'{{instance=~"{regex}", mode="idle"}}[30s])))'
    )


def node_memory_instant_query(node: str) -> str:
    """Instant node memory utilization percentage (0-100)."""
    regex = _node_instance_regex(node)
    return (
        f'100 * (1 - node_memory_MemAvailable_bytes{{instance=~"{regex}"}}'
        f' / node_memory_MemTotal_bytes{{instance=~"{regex}"}})'
    )


def build_window_metric_queries(window_seconds: float) -> dict[str, str]:
    """Return every window-average query used for ``metrics.json`` / headroom."""
    queries: dict[str, str] = {}
    for tool in AGENT_NAMES:
        queries[f"agent_cpu_cores_{tool}"] = agent_cpu_query(tool, window_seconds)
        queries[f"agent_memory_mib_{tool}"] = agent_memory_query(tool, window_seconds)
    for node in WORKER_NODES:
        slug = node.replace("-", "")
        queries[f"node_cpu_pct_{slug}"] = node_cpu_query(node, window_seconds)
        queries[f"node_memory_pct_{slug}"] = node_memory_query(node, window_seconds)
    return queries


def build_supporting_metric_queries(window_seconds: float) -> dict[str, str]:
    """Return stability-only queries recorded alongside ``metrics.json``."""
    queries: dict[str, str] = {}
    for node in WORKER_NODES:
        slug = node.replace("-", "")
        queries[f"node_cpu_steal_pct_{slug}"] = node_cpu_steal_query(node, window_seconds)
    for component in MONITOR_COMPONENTS:
        queries[f"monitor_cpu_cores_{component}"] = monitor_cpu_query(component, window_seconds)
        queries[f"monitor_memory_mib_{component}"] = monitor_memory_query(component, window_seconds)
    queries["control_plane_cpu_cores"] = control_plane_cpu_query(window_seconds)
    queries["control_plane_memory_mib"] = control_plane_memory_query(window_seconds)
    return queries


def build_instant_stabilization_queries() -> dict[str, str]:
    """Queries used for the pre-window baseline and quiescence comparison."""
    queries: dict[str, str] = {}
    for tool in AGENT_NAMES:
        queries[f"agent_cpu_cores_{tool}"] = agent_cpu_instant_query(tool)
        queries[f"agent_memory_mib_{tool}"] = agent_memory_instant_query(tool)
    for node in WORKER_NODES:
        slug = node.replace("-", "")
        queries[f"node_cpu_pct_{slug}"] = node_cpu_instant_query(node)
        queries[f"node_memory_pct_{slug}"] = node_memory_instant_query(node)
    return queries


__all__: Sequence[str] = (
    "AGENT_NAMES",
    "AGENT_SELECTORS",
    "CONTROL_PLANE_NAMESPACE",
    "CONTROL_PLANE_POD_REGEX",
    "DEFAULT_TIMEOUT_SECONDS",
    "MONITOR_COMPONENTS",
    "MONITOR_NAMESPACE",
    "PrometheusClient",
    "PrometheusError",
    "WORKER_NODES",
    "agent_cpu_instant_query",
    "agent_cpu_query",
    "agent_memory_instant_query",
    "agent_memory_query",
    "build_instant_stabilization_queries",
    "build_supporting_metric_queries",
    "build_window_metric_queries",
    "container_cpu_query",
    "container_throttled_periods_query",
    "control_plane_cpu_query",
    "control_plane_memory_query",
    "format_seconds",
    "monitor_cpu_query",
    "monitor_memory_query",
    "node_cpu_instant_query",
    "node_cpu_query",
    "node_cpu_steal_query",
    "node_memory_instant_query",
    "node_memory_query",
)
