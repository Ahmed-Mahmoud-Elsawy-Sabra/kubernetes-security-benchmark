"""Tests for bench.cluster: parsers, subprocess runner, and ClusterBackend.

The live cluster path is not exercised; a CommandRunner fake and a fake
``urlopen`` route every kubectl/helm/ssh/generator interaction to in-memory
fixtures and record call order.
"""

from __future__ import annotations

import json
import sys
import unittest
import urllib.error
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from unittest import mock

from bench import cluster
from bench.cluster import (
    DEFAULT_FORTIO_IMAGE,
    DEFAULT_GENERATOR_URL,
    DEFAULT_PROMETHEUS_URL,
    BackendUnavailable,
    ChronyParseError,
    ClusterBackend,
    CommandResult,
    SubprocessRunner,
    _quiescence_differences,
    build_fortio_job_manifest,
    build_runtime_tool_health,
    extract_json_object,
    fortio_job_name,
    generator_status_is_done,
    generator_status_is_idle,
    parse_chrony_tracking,
    parse_cpu_quantity,
    parse_daemonsets,
    parse_deployments,
    parse_endpoints,
    parse_helm_releases,
    parse_networkpolicies,
    parse_nodes,
    parse_pods,
    parse_tracing_policies,
)
from bench.prometheus import (
    PrometheusError,
    build_supporting_metric_queries,
    build_window_metric_queries,
)
from bench.runner import BackendError, WindowSpec
from bench.settings import build_settings

BASE_NS = 1_790_000_000_000_000_000
LOADS = {"QPS_inter": 60, "QPS_intra": 40, "C_inter": 8, "C_intra": 4}


# --------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------
def pod_fixture(
    name: str,
    namespace: str,
    app: str,
    node: str,
    ip: str,
    *,
    phase: str = "Running",
    ready: bool = True,
    restarts: int = 0,
    labels: dict[str, str] | None = None,
    containers: list[dict[str, Any]] | None = None,
    container_statuses: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    pod_labels = {"app": app}
    if labels:
        pod_labels.update(labels)
    if containers is None:
        containers = [
            {
                "name": app,
                "image": "example/image:pinned",
                "resources": {"requests": {"cpu": "100m"}, "limits": {"cpu": "500m"}},
            }
        ]
    if container_statuses is None:
        container_statuses = [
            {
                "name": containers[0]["name"],
                "image": containers[0]["image"],
                "containerID": f"containerd://{name}",
                "restartCount": restarts,
                "state": {"running": {"startedAt": "2026-12-20T00:00:00Z"}},
            }
        ]
    return {
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": pod_labels,
            "creationTimestamp": "2026-12-20T00:00:00Z",
        },
        "spec": {"nodeName": node, "containers": containers},
        "status": {
            "phase": phase,
            "podIP": ip,
            "startTime": "2026-12-20T00:00:00Z",
            "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
            "containerStatuses": container_statuses,
        },
    }


def node_fixture(name: str, *, role: str = "worker", ready: bool = True) -> dict[str, Any]:
    labels = {"kubernetes.io/hostname": name}
    if role == "control-plane":
        labels["node-role.kubernetes.io/control-plane"] = ""
    return {
        "metadata": {"name": name, "labels": labels},
        "status": {
            "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
            "nodeInfo": {
                "kubeletVersion": "v1.33.1",
                "containerRuntimeVersion": "containerd://2.1.4",
                "kernelVersion": "6.8.0-45-generic",
                "osImage": "Ubuntu 24.04 LTS",
            },
        },
    }


def fortio_document(run_id: str = "b001-r01-base", window_id: str = "inter") -> dict[str, Any]:
    total = 7200
    return {
        "URL": "http://web-w2.tenant-a.svc.cluster.local/",
        "Labels": f"{run_id}-{window_id}",
        "RequestedQPS": "60",
        "ActualQPS": 60.0,
        "ActualDuration": 120.0,
        "DurationHistogram": {
            "Count": total,
            "Min": 0.001,
            "Max": 0.05,
            "Percentiles": [
                {"Percentage": 50, "Value": 0.002},
                {"Percentage": 95, "Value": 0.008},
                {"Percentage": 99, "Value": 0.012},
            ],
            "Data": [],
        },
        "StatusCodes": {"200": total},
        "ConnectionErrors": 0,
    }


class FakeCommandRunner:
    def __init__(self, handler: Callable[[list[str], str | None], Any]) -> None:
        self.handler = handler
        self.calls: list[dict[str, Any]] = []

    def run(
        self,
        argv: list[str] | tuple[str, ...],
        *,
        input_text: str | None = None,
        timeout: float | None = None,
    ) -> CommandResult:
        args = [str(item) for item in argv]
        self.calls.append({"argv": args, "input": input_text, "timeout": timeout})
        result = self.handler(args, input_text)
        if isinstance(result, Exception):
            raise result
        if isinstance(result, CommandResult):
            return result
        if isinstance(result, str):
            return CommandResult(tuple(args), 0, result, "")
        if isinstance(result, dict):
            return CommandResult(tuple(args), 0, json.dumps(result), "")
        if result is None:
            return CommandResult(tuple(args), 0, "", "")
        raise TypeError(f"unexpected fake command result: {result!r}")


class HttpResponse:
    def __init__(self, body: Any, *, status: int = 200) -> None:
        if isinstance(body, (bytes, bytearray)):
            self._raw = bytes(body)
        elif isinstance(body, str):
            self._raw = body.encode("utf-8")
        else:
            self._raw = json.dumps(body).encode("utf-8")
        self.status = status

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "HttpResponse":
        return self

    def __exit__(self, *exc: Any) -> None:
        return None


class FakeGeneratorHTTP:
    """Minimal probe-generator HTTP surface with a synchronous state machine."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, Any]] = []
        self.state = "idle"
        self.mode: str | None = None
        self.done = False
        self.fail_health = False
        self.fail_stop = False
        self.reject_runs = False
        self.validity_polls_before_done = 0
        self._validity_polls = 0
        self.status_script: list[dict[str, Any]] = []
        self.unreachable = False

    def __call__(self, request: Any, timeout: float | None = None) -> HttpResponse:
        method = request.get_method() if hasattr(request, "get_method") else request.method
        path = urllib.parse.urlsplit(request.full_url).path
        data = request.data
        payload = json.loads(data.decode("utf-8")) if data else None
        self.requests.append((method, path, payload))
        if self.unreachable:
            raise urllib.error.URLError("connection refused")
        if path == "/healthz":
            if self.fail_health:
                return HttpResponse("down", status=503)
            return HttpResponse("ok")
        if method == "POST" and path == "/run":
            if self.reject_runs:
                return HttpResponse({"ok": False, "status": "rejected", "error": "busy"})
            self.mode = payload.get("mode")
            self.done = False
            if self.mode == "validity":
                self.state = "validity"
                self._validity_polls = 0
            else:
                self.state = "streaming"
            return HttpResponse({"status": "accepted"})
        if method == "POST" and path == "/stop":
            if self.fail_stop:
                return HttpResponse("stop failed", status=500)
            self.state = "idle"
            self.done = False
            return HttpResponse({"status": "stopped"})
        if method == "GET" and path == "/status":
            if self.status_script:
                return HttpResponse(self.status_script.pop(0))
            if self.state == "validity":
                self._validity_polls += 1
                if self._validity_polls > self.validity_polls_before_done:
                    self.state = "done"
                    self.done = True
            return HttpResponse({"state": self.state, "mode": self.mode, "done": self.done})
        raise AssertionError(f"unexpected generator request: {method} {path}")

    def paths(self) -> list[tuple[str, str]]:
        return [(method, path) for method, path, _ in self.requests]


def sample_metric_value(expression: str) -> float:
    if "container_cpu_cfs_throttled_periods_total" in expression:
        return 0.0
    if "container_cpu_usage_seconds_total" in expression:
        if 'pod="fortio-' in expression:
            return 0.30
        if 'pod="probe-generator-' in expression:
            return 0.10
        if 'pod=~"falco-' in expression:
            return 0.05
        if 'pod=~"tetragon-' in expression:
            return 0.06
        if 'pod=~"cilium-' in expression:
            return 0.08
        if "node_cpu_seconds_total" in expression:
            return 25.0
        return 0.01
    if "container_memory_working_set_bytes" in expression:
        if 'pod=~"falco-' in expression:
            return 200.0
        if 'pod=~"tetragon-' in expression:
            return 220.0
        if 'pod=~"cilium-' in expression:
            return 150.0
        return 64.0
    if "node_cpu_seconds_total" in expression:
        return 25.0
    if "node_memory_MemAvailable_bytes" in expression:
        return 40.0
    return 0.0


class FakePrometheus:
    def __init__(self, value_fn: Callable[[str], float | None] | None = None, *, base_url: str = "http://prom.test:9090") -> None:
        self.base_url = base_url
        self.value_fn = value_fn or sample_metric_value
        self.queries: list[tuple[str, float | None]] = []
        self.check_error: Exception | None = None
        self.checked = 0

    def query_scalar(self, expression: str, *, at: float | None = None) -> float | None:
        self.queries.append((expression, at))
        return self.value_fn(expression)

    def check(self) -> None:
        self.checked += 1
        if self.check_error is not None:
            raise self.check_error


class FakeClock:
    def __init__(self, start_ns: int = BASE_NS) -> None:
        self.now = start_ns
        self.sleeps: list[float] = []

    def clock(self) -> int:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += int(round(seconds * 1_000_000_000))


class ClusterHarness:
    """In-memory cluster for ClusterBackend tests."""

    def __init__(self, *, runtime: str = "none", network_policy: str = "off") -> None:
        self.runtime = runtime
        self.network_policy = network_policy
        self.applied: list[dict[str, Any]] = []
        self.deleted_jobs: list[str] = []
        self.jobs: dict[str, str] = {}
        self.job_pods: dict[str, dict[str, Any]] = {}
        self.job_status_overrides: dict[str, str] = {}
        self.pods_missing_for_jobs = False
        self.delete_failure = False
        self.missing_log_paths: set[str] = set()
        self.generator_lines = []
        self.validity_lines = []
        self.tool_logs_lines = [json.dumps({"rule": "Research Python Runtime Probe"})]
        self.tool_log_pod_calls: list[list[str]] = []
        self.chrony: dict[str, tuple[str, str]] = {
            "cp-1": ("0.001000", "fast"),
            "worker-1": ("0.002000", "slow"),
            "worker-2": ("0.000500", "slow"),
        }
        self.ssh_fail_nodes: set[str] = set()
        self.fail_helm_version = False
        self.fail_ssh_version = False
        self.active_jobs_script: list[list[str]] | None = None
        self.helm_releases: list[dict[str, Any]] | None = None
        self.tracing_policies: list[str] | None = None
        self.falco_ready = 3
        self.fortio_logs_by_pod: dict[str, str] = {}
        self.default_fortio_logs = json.dumps(fortio_document()) + "\n"

    # -- command result helpers ----------------------------------------
    @staticmethod
    def ok(argv: list[str], stdout: str = "") -> CommandResult:
        return CommandResult(tuple(argv), 0, stdout, "")

    @staticmethod
    def fail(argv: list[str], stderr: str = "boom", returncode: int = 1) -> CommandResult:
        return CommandResult(tuple(argv), returncode, "", stderr)

    def json(self, argv: list[str], payload: Any) -> CommandResult:
        return self.ok(argv, json.dumps(payload))

    # -- state documents ------------------------------------------------
    def base_pods(self) -> list[dict[str, Any]]:
        pods = [
            pod_fixture("web-w1-abc", "tenant-a", "web-w1", "worker-1", "10.244.1.11"),
            pod_fixture("web-w2-def", "tenant-a", "web-w2", "worker-2", "10.244.2.12"),
            pod_fixture(
                "probe-generator-abc",
                "tenant-a",
                "probe-generator",
                "worker-1",
                "10.244.1.50",
                containers=[
                    {
                        "name": "probe-generator",
                        "image": "example/probe-generator:pinned",
                        "resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
                    }
                ],
            ),
            pod_fixture("web-b-123", "tenant-b", "web", "worker-2", "10.244.2.21"),
            pod_fixture("test-client-b-123", "tenant-b", "test-client", "worker-2", "10.244.2.22"),
            pod_fixture("web-c-456", "tenant-c", "web", "worker-2", "10.244.2.31"),
            pod_fixture("test-client-c-456", "tenant-c", "test-client", "worker-2", "10.244.2.32"),
        ]
        if self.runtime == "falco":
            pods.append(
                pod_fixture(
                    "falco-pod-1",
                    "falco",
                    "falco",
                    "worker-1",
                    "10.244.1.70",
                    labels={"app.kubernetes.io/name": "falco"},
                    containers=[{"name": "falco", "image": "falcosecurity/falco:0.40.0"}],
                )
            )
            pods.append(
                pod_fixture(
                    "falco-operator-1",
                    "falco",
                    "falco",
                    "cp-1",
                    "10.244.0.71",
                    labels={"app.kubernetes.io/name": "falco-operator"},
                    containers=[{"name": "falco-operator", "image": "falcosecurity/falco-operator:0.1.0"}],
                )
            )
        elif self.runtime == "tetragon":
            pods.append(
                pod_fixture(
                    "tetragon-pod-1",
                    "kube-system",
                    "tetragon",
                    "worker-1",
                    "10.244.1.72",
                    labels={"app.kubernetes.io/name": "tetragon"},
                    containers=[{"name": "tetragon", "image": "quay.io/cilium/tetragon:v1.8.0"}],
                )
            )
        return pods

    def daemonsets(self) -> list[dict[str, Any]]:
        items = [
            {"metadata": {"namespace": "kube-system", "name": "cilium"}, "status": {"desiredNumberScheduled": 3, "numberReady": 3, "numberAvailable": 3, "updatedNumberScheduled": 3}},
        ]
        if self.runtime == "falco":
            items.append(
                {
                    "metadata": {"namespace": "falco", "name": "falco"},
                    "status": {
                        "desiredNumberScheduled": 3,
                        "numberReady": self.falco_ready,
                        "numberAvailable": self.falco_ready,
                        "updatedNumberScheduled": 3,
                    },
                }
            )
        elif self.runtime == "tetragon":
            items.append(
                {
                    "metadata": {"namespace": "kube-system", "name": "tetragon"},
                    "status": {"desiredNumberScheduled": 3, "numberReady": 3, "numberAvailable": 3, "updatedNumberScheduled": 3},
                }
            )
        return items

    def state_documents(self) -> dict[str, Any]:
        releases = self.helm_releases
        if releases is None:
            releases = [
                {"name": "cilium", "namespace": "kube-system", "status": "deployed", "chart": "cilium-1.20.5", "revision": "1"}
            ]
            if self.runtime == "falco":
                releases.append({"name": "falco", "namespace": "falco", "status": "deployed", "chart": "falco-9.2.2", "revision": "1"})
            elif self.runtime == "tetragon":
                releases.append({"name": "tetragon", "namespace": "kube-system", "status": "deployed", "chart": "tetragon-1.8.0", "revision": "1"})
        policies = ["default-deny-all", "allow-dns-egress", "allow-same-tenant"] if self.network_policy == "on" else []
        return {
            "nodes": {"items": [node_fixture("cp-1", role="control-plane"), node_fixture("worker-1"), node_fixture("worker-2")]},
            "pods": {"items": self.base_pods()},
            "deployments": {
                "items": [
                    {"metadata": {"namespace": ns, "name": name}, "spec": {"replicas": 1}, "status": {"readyReplicas": 1, "availableReplicas": 1}}
                    for ns, name in (
                        ("tenant-a", "web-w1"),
                        ("tenant-a", "web-w2"),
                        ("tenant-a", "probe-generator"),
                        ("tenant-b", "web"),
                        ("tenant-b", "test-client"),
                        ("tenant-c", "web"),
                        ("tenant-c", "test-client"),
                    )
                ]
            },
            "daemonsets": {"items": self.daemonsets()},
            "endpoints": {
                "items": [
                    {"metadata": {"namespace": ns, "name": name}, "subsets": [{"addresses": [{"ip": ip}]}]}
                    for ns, name, ip in (
                        ("tenant-a", "web-w1", "10.244.1.11"),
                        ("tenant-a", "web-w2", "10.244.2.12"),
                        ("tenant-b", "web", "10.244.2.21"),
                        ("tenant-c", "web", "10.244.2.31"),
                    )
                ]
            },
            "networkpolicy": {
                "items": [
                    {"metadata": {"namespace": ns, "name": name}}
                    for ns in ("tenant-a", "tenant-b", "tenant-c")
                    for name in policies
                ]
            },
            "helm_releases": releases,
            "tracing_policies": self.tracing_policies
            if self.tracing_policies is not None
            else (["research-python-exec"] if self.runtime == "tetragon" else []),
        }

    # -- program dispatch ----------------------------------------------
    def __call__(self, argv: list[str], input_text: str | None) -> CommandResult:
        program = argv[0]
        rest = argv[1:]
        if program == "ssh":
            return self.handle_ssh(argv, rest)
        if program == "helm":
            return self.handle_helm(argv, rest)
        if program == "kubectl":
            return self.handle_kubectl(argv, rest, input_text)
        if program == "bash":
            return self.ok(argv)
        return self.fail(argv, f"unexpected program {program}", 127)

    def handle_ssh(self, argv: list[str], rest: list[str]) -> CommandResult:
        if rest == ["-V"]:
            if self.fail_ssh_version:
                return self.fail(argv, "ssh: not found")
            return self.ok(argv, "OpenSSH_9.6p1, OpenSSL 3.0.13")
        target, command = rest[-2], rest[-1]
        self.assert_command(command == "chronyc tracking", argv)
        node = target.split("@")[-1]
        if node in self.ssh_fail_nodes:
            return self.fail(argv, "ssh: connect timed out", 255)
        offset, direction = self.chrony[node]
        text = (
            "Reference ID    : 1A2B3C4D (ntp.example)\n"
            f"System time     : {offset} seconds {direction} of NTP time\n"
            "Last offset     : +0.000000001 seconds\n"
        )
        return self.ok(argv, text)

    def handle_helm(self, argv: list[str], rest: list[str]) -> CommandResult:
        if rest == ["version", "--short"]:
            if self.fail_helm_version:
                return self.fail(argv, "helm not configured")
            return self.ok(argv, "v3.16.0+g0f2c1a7")
        if rest == ["list", "-A", "-o", "json"]:
            return self.json(argv, self.state_documents()["helm_releases"])
        return self.fail(argv, f"unexpected helm command: {rest}")

    def handle_kubectl(self, argv: list[str], rest: list[str], input_text: str | None) -> CommandResult:
        verb = rest[0]
        if verb == "apply":
            manifest = json.loads(input_text or "{}")
            self.applied.append(manifest)
            name = manifest["metadata"]["name"]
            state = "complete"
            for needle, override in self.job_status_overrides.items():
                if needle.startswith("="):
                    if name == needle[1:]:
                        state = override
                elif needle in name:
                    state = override
            self.jobs[name] = state
            template = manifest["spec"]["template"]
            container = template["spec"]["containers"][0]
            pod_name = f"{name}-pod"
            self.job_pods[name] = pod_fixture(
                pod_name,
                manifest["metadata"]["namespace"],
                "fortio-client",
                template["spec"]["nodeSelector"]["kubernetes.io/hostname"],
                "10.244.1.99",
                labels={"job-name": name, **template["metadata"]["labels"]},
                containers=[
                    {
                        "name": container["name"],
                        "image": container["image"],
                        "resources": container["resources"],
                    }
                ],
            )
            return self.ok(argv, f"job.batch/{name} created")
        if verb == "delete":
            self.assert_command(rest[1] == "job", argv)
            name = rest[2]
            if self.delete_failure:
                return self.fail(argv, "delete forbidden")
            self.jobs.pop(name, None)
            self.job_pods.pop(name, None)
            self.deleted_jobs.append(name)
            return self.ok(argv, f'job.batch "{name}" deleted')
        if verb == "get":
            return self.handle_get(argv, rest)
        if verb == "logs":
            namespace = rest[rest.index("-n") + 1]
            pod = rest[rest.index("-n") + 2]
            if namespace == "tenant-a":
                return self.ok(argv, self.fortio_logs_by_pod.get(pod, self.default_fortio_logs))
            self.tool_log_pod_calls.append(argv)
            return self.ok(argv, "\n".join(self.tool_logs_lines) + "\n")
        if verb == "exec":
            path = rest[-1]
            if any(needle in path for needle in self.missing_log_paths):
                return self.fail(argv, f"No such file or directory: {path}")
            lines = self.validity_lines if "validity-" in path else self.generator_lines
            body = "\n".join(json.dumps(line) for line in lines)
            if body:
                body += "\n"
            return self.ok(argv, body)
        return self.fail(argv, f"unexpected kubectl command: {rest}")

    def handle_get(self, argv: list[str], rest: list[str]) -> CommandResult:
        resource = rest[1]
        docs = self.state_documents()
        if resource == "nodes":
            return self.json(argv, docs["nodes"])
        if resource == "pods":
            if "-A" in rest:
                return self.json(argv, docs["pods"])
            selector = rest[rest.index("-l") + 1]
            if selector == "app=probe-generator":
                items = [
                    pod
                    for pod in self.base_pods()
                    if pod["metadata"]["namespace"] == "tenant-a"
                    and pod["metadata"]["labels"].get("app") == "probe-generator"
                ]
                return self.json(argv, {"items": items})
            if selector.startswith("job-name="):
                if self.pods_missing_for_jobs:
                    return self.json(argv, {"items": []})
                job_name = selector.split("=", 1)[1]
                pod = self.job_pods.get(job_name)
                return self.json(argv, {"items": [pod] if pod else []})
            if selector == "app.kubernetes.io/name=falco":
                items = [
                    pod
                    for pod in docs["pods"]["items"]
                    if pod["metadata"]["namespace"] == "falco"
                    and pod["metadata"]["labels"].get("app.kubernetes.io/name") == "falco"
                ]
                return self.json(argv, {"items": items})
            return self.fail(argv, f"unexpected pod selector: {selector}")
        if resource == "jobs":
            self.assert_command("-l" in rest and "app=fortio-client" in rest, argv)
            if self.active_jobs_script is not None:
                names = self.active_jobs_script.pop(0) if self.active_jobs_script else []
            else:
                names = list(self.jobs)
            return self.json(
                argv,
                {"items": [{"metadata": {"name": name, "namespace": "tenant-a"}} for name in names]},
            )
        if resource == "job":
            name = rest[2]
            state = self.jobs.get(name)
            if state is None:
                return self.fail(argv, f'Error from server (NotFound): jobs.batch "{name}" not found')
            if state == "complete":
                return self.json(argv, {"status": {"succeeded": 1, "conditions": [{"type": "Complete", "status": "True"}]}})
            if state == "failed":
                return self.json(argv, {"status": {"failed": 1, "conditions": [{"type": "Failed", "status": "True"}]}})
            return self.json(argv, {"status": {}})
        if resource == "deployments":
            return self.json(argv, docs["deployments"])
        if resource == "daemonsets":
            return self.json(argv, docs["daemonsets"])
        if resource == "endpoints":
            return self.json(argv, docs["endpoints"])
        if resource == "networkpolicy":
            return self.json(argv, docs["networkpolicy"])
        if resource == "tracingpolicies.cilium.io":
            policies = docs["tracing_policies"]
            if not policies:
                return self.fail(argv, 'error: the server doesn\'t have a resource type "tracingpolicies"')
            return self.json(argv, {"items": [{"metadata": {"name": name}} for name in policies]})
        return self.fail(argv, f"unexpected kubectl get: {rest}")

    @staticmethod
    def assert_command(condition: bool, argv: list[str]) -> None:
        if not condition:
            raise AssertionError(f"unexpected command shape: {argv!r}")


# --------------------------------------------------------------------------
# parser tests
# --------------------------------------------------------------------------
class ParserTests(unittest.TestCase):
    def test_parse_cpu_quantity(self) -> None:
        self.assertAlmostEqual(parse_cpu_quantity("500m"), 0.5)
        self.assertAlmostEqual(parse_cpu_quantity("2"), 2.0)
        self.assertAlmostEqual(parse_cpu_quantity("1.5"), 1.5)
        self.assertAlmostEqual(parse_cpu_quantity(3), 3.0)
        self.assertAlmostEqual(parse_cpu_quantity(0.25), 0.25)
        self.assertIsNone(parse_cpu_quantity(None))
        self.assertIsNone(parse_cpu_quantity(""))
        for bad in ("abc", "m", True, -1, "NaN"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_cpu_quantity(bad)

    def test_parse_nodes(self) -> None:
        document = {
            "items": [
                node_fixture("cp-1", role="control-plane"),
                node_fixture("worker-1"),
                node_fixture("worker-2", ready=False),
            ]
        }
        nodes = parse_nodes(document)
        self.assertEqual([node["name"] for node in nodes], ["cp-1", "worker-1", "worker-2"])
        self.assertEqual(nodes[0]["roles"], ["control-plane"])
        self.assertEqual(nodes[1]["roles"], ["worker"])
        self.assertTrue(nodes[0]["ready"])
        self.assertFalse(nodes[2]["ready"])
        self.assertEqual(nodes[0]["kubelet_version"], "v1.33.1")

    def test_parse_pods_extracts_status_and_container_issues(self) -> None:
        healthy = pod_fixture("web-1", "tenant-a", "web-w1", "worker-1", "10.244.1.11", restarts=2)
        crashing = pod_fixture(
            "web-2",
            "tenant-a",
            "web-w2",
            "worker-2",
            "10.244.2.12",
            phase="Pending",
            ready=False,
            container_statuses=[
                {
                    "name": "web",
                    "image": "example/image:pinned",
                    "containerID": "containerd://web-2",
                    "restartCount": 4,
                    "state": {
                        "waiting": {"reason": "CrashLoopBackOff"},
                        "terminated": {"exitCode": 2, "reason": "Error"},
                    },
                }
            ],
        )
        pods = parse_pods({"items": [healthy, crashing]})
        self.assertEqual(pods[0]["name"], "web-1")
        self.assertEqual(pods[0]["app"], "web-w1")
        self.assertEqual(pods[0]["node"], "worker-1")
        self.assertEqual(pods[0]["pod_ip"], "10.244.1.11")
        self.assertTrue(pods[0]["ready"])
        self.assertEqual(pods[0]["restart_count"], 2)
        self.assertEqual(pods[0]["image"], "example/image:pinned")
        self.assertEqual(pods[0]["container_id"], "containerd://web-1")
        self.assertEqual(pods[0]["container_issues"], [])

        self.assertEqual(pods[1]["phase"], "Pending")
        self.assertFalse(pods[1]["ready"])
        self.assertEqual(pods[1]["restart_count"], 4)
        issues = " | ".join(pods[1]["container_issues"])
        self.assertIn("CrashLoopBackOff", issues)
        self.assertIn("terminated Error (exit 2)", issues)

    def test_parse_deployments_daemonsets_endpoints(self) -> None:
        deployments = parse_deployments(
            {
                "items": [
                    {
                        "metadata": {"namespace": "tenant-a", "name": "web-w1"},
                        "spec": {"replicas": 1},
                        "status": {"readyReplicas": 1, "availableReplicas": 1},
                    }
                ]
            }
        )
        self.assertEqual(
            deployments,
            [{"namespace": "tenant-a", "name": "web-w1", "replicas": 1, "ready_replicas": 1, "available_replicas": 1}],
        )
        daemonsets = parse_daemonsets(
            {
                "items": [
                    {
                        "metadata": {"namespace": "kube-system", "name": "cilium"},
                        "status": {"desiredNumberScheduled": 3, "numberReady": 2, "numberAvailable": 2, "updatedNumberScheduled": 3},
                    }
                ]
            }
        )
        self.assertEqual(daemonsets[0]["desired"], 3)
        self.assertEqual(daemonsets[0]["ready"], 2)
        endpoints = parse_endpoints(
            {
                "items": [
                    {
                        "metadata": {"namespace": "tenant-a", "name": "web-w1"},
                        "subsets": [
                            {"addresses": [{"ip": "10.244.1.11"}, {"ip": "10.244.1.11"}], "notReadyAddresses": [{"ip": "10.244.1.12"}]},
                            {"addresses": [{"ip": "10.244.1.13"}]},
                        ],
                    }
                ]
            }
        )
        self.assertEqual(endpoints, {"tenant-a/web-w1": ["10.244.1.11", "10.244.1.13"]})

    def test_parse_network_policies_and_tracing_policies(self) -> None:
        policies = parse_networkpolicies(
            {
                "items": [
                    {"metadata": {"namespace": "tenant-b", "name": "allow-same-tenant"}},
                    {"metadata": {"namespace": "tenant-a", "name": "default-deny-all"}},
                    {"metadata": {"namespace": "tenant-a", "name": "allow-dns-egress"}},
                    {"metadata": {"namespace": "tenant-c", "name": "default-deny-all"}},
                    {"metadata": {"namespace": "kube-system", "name": "ignored"}},
                ]
            }
        )
        self.assertEqual(policies["tenant-a"], ["allow-dns-egress", "default-deny-all"])
        self.assertEqual(policies["tenant-b"], ["allow-same-tenant"])
        self.assertEqual(policies["tenant-c"], ["default-deny-all"])
        self.assertNotIn("kube-system", policies)

        names = parse_tracing_policies(
            {"items": [{"metadata": {"name": "research-python-exec"}}, {"metadata": {"name": "aaa"}}]}
        )
        self.assertEqual(names, ["aaa", "research-python-exec"])

    def test_parse_helm_releases(self) -> None:
        text = json.dumps(
            [
                {"name": "cilium", "namespace": "kube-system", "status": "DEPLOYED", "chart": "cilium-1.20.5", "revision": 1},
                {"name": "falco", "namespace": "falco", "status": "deployed", "chart": "falco-9.2.2", "revision": "2"},
            ]
        )
        releases = parse_helm_releases(text)
        self.assertEqual([release["name"] for release in releases], ["cilium", "falco"])
        self.assertEqual(releases[0]["status"], "deployed")
        self.assertEqual(releases[0]["revision"], "1")
        self.assertEqual(parse_helm_releases("[]"), [])
        self.assertEqual(parse_helm_releases(""), [])
        with self.assertRaises(ValueError):
            parse_helm_releases("not json")
        with self.assertRaises(ValueError):
            parse_helm_releases({"name": "cilium"})
        # Non-mapping entries inside a valid JSON array are skipped.
        self.assertEqual(parse_helm_releases([1, "x", None]), [])

    def test_parse_chrony_tracking(self) -> None:
        fast = "Reference ID    : 1A2B3C4D\nSystem time     : 0.001234 seconds fast of NTP time\n"
        slow = "System time     : 0.005000 seconds slow of NTP time\n"
        self.assertAlmostEqual(parse_chrony_tracking(fast), 1.234)
        self.assertAlmostEqual(parse_chrony_tracking(slow), -5.0)
        self.assertAlmostEqual(
            parse_chrony_tracking("System time : 0.000100 seconds slow of NTP time"),
            -0.1,
        )
        for bad in ("", "No system time here", "System time : fast of NTP time"):
            with self.subTest(bad=bad):
                with self.assertRaises(ChronyParseError):
                    parse_chrony_tracking(bad)

    def test_runtime_tool_health(self) -> None:
        state_docs = ClusterHarness(runtime="falco").state_documents()
        pods = parse_pods(state_docs["pods"])
        daemonsets = parse_daemonsets(state_docs["daemonsets"])
        health = build_runtime_tool_health({"pods": pods, "daemonsets": daemonsets}, "falco")
        self.assertTrue(health["installed"])
        self.assertTrue(health["healthy"], health["errors"])

        # The operator pod is supporting infrastructure: it is ignored even if
        # it carries the falco label, and on its own it does not count as a
        # healthy detection agent.
        operator = next(pod for pod in pods if pod["name"] == "falco-operator-1")
        operator["labels"] = {"app.kubernetes.io/name": "falco"}
        operator_only = build_runtime_tool_health(
            {"pods": [operator], "daemonsets": daemonsets}, "falco"
        )
        self.assertTrue(operator_only["installed"])
        self.assertFalse(operator_only["healthy"])
        self.assertTrue(any("no falco pods found" in error for error in operator_only["errors"]))

    def test_runtime_tool_health_errors_and_absence(self) -> None:
        state_docs = ClusterHarness(runtime="falco").state_documents()
        pods = parse_pods(state_docs["pods"])
        daemonsets = parse_daemonsets(state_docs["daemonsets"])
        # Unhealthy daemonset and unhealthy/not-ready falco pod.
        bad_daemonsets = [dict(item) for item in daemonsets]
        for item in bad_daemonsets:
            if item["name"] == "falco":
                item["ready"] = 2
        bad_pods = [dict(pod) for pod in pods]
        for pod in bad_pods:
            if pod["name"] == "falco-pod-1":
                pod["phase"] = "Pending"
                pod["ready"] = False
                pod["container_issues"] = ["falco: waiting CrashLoopBackOff"]
        health = build_runtime_tool_health({"pods": bad_pods, "daemonsets": bad_daemonsets}, "falco")
        self.assertTrue(health["installed"])
        self.assertFalse(health["healthy"])
        joined = " | ".join(health["errors"])
        self.assertIn("2/3", joined)
        self.assertIn("phase is 'Pending'", joined)
        self.assertIn("not Ready", joined)
        self.assertIn("CrashLoopBackOff", joined)

        missing = build_runtime_tool_health({"pods": [], "daemonsets": []}, "tetragon")
        self.assertEqual(missing, {"installed": False, "healthy": False, "errors": []})
        with self.assertRaises(ValueError):
            build_runtime_tool_health({"pods": [], "daemonsets": []}, "cilium")

    def test_generator_status_helpers(self) -> None:
        for status in (
            {"state": "idle", "mode": None, "done": False},
            {"state": "stopped"},
            {"state": "done"},
            {"state": "completed"},
            {"running": False},
            {"mode": None},
            {},
        ):
            with self.subTest(status=status):
                self.assertTrue(generator_status_is_idle(status))
        for status in (
            {"state": "streaming"},
            {"state": "validity", "done": False},
            {"running": True},
            None,
            "idle",
        ):
            with self.subTest(status=status):
                self.assertFalse(generator_status_is_idle(status))
        for status in (
            {"done": True},
            {"state": "done"},
            {"state": "idle"},
            {"state": "completed"},
            {"state": "stopped"},
        ):
            with self.subTest(status=status):
                self.assertTrue(generator_status_is_done(status))
        for status in ({"done": False, "state": "validity"}, {}, None, "done"):
            with self.subTest(status=status):
                self.assertFalse(generator_status_is_done(status))

    def test_extract_json_object(self) -> None:
        doc = {"DurationHistogram": {"Count": 3}, "x": 1}
        self.assertEqual(extract_json_object("log line\n" + json.dumps(doc) + "\n"), doc)
        self.assertEqual(
            extract_json_object('[1, 2] {"a": 1} {"DurationHistogram": {"Count": 3}}', required_key="DurationHistogram"),
            {"DurationHistogram": {"Count": 3}},
        )
        self.assertIsNone(extract_json_object("no json here"))
        self.assertIsNone(extract_json_object(""))
        self.assertIsNone(extract_json_object('{"other": 1}', required_key="DurationHistogram"))
        self.assertEqual(extract_json_object('prefix {"a": {"b": 2}} suffix'), {"a": {"b": 2}})

    def test_fortio_job_name(self) -> None:
        self.assertEqual(fortio_job_name("b001-r01-base", "inter"), "fortio-b001-r01-base-inter")
        self.assertEqual(fortio_job_name("b001-r01-base", "inter-warmup"), "fortio-b001-r01-base-inter-warmup")
        sanitized = fortio_job_name("Run_ID/01", "Window:Inter")
        self.assertEqual(sanitized, "fortio-run-id-01-window-inter")
        long_name = fortio_job_name("b" * 40 + "-r01-np-tetragon", "intra-warmup")
        self.assertLessEqual(len(long_name), 63)
        self.assertEqual(long_name, fortio_job_name("b" * 40 + "-r01-np-tetragon", "intra-warmup"))
        self.assertFalse(long_name.endswith("-"))
        self.assertTrue(long_name.startswith("fortio-"))

    def test_build_fortio_job_manifest(self) -> None:
        manifest = build_fortio_job_manifest(
            job_name="fortio-b001-r01-base-inter",
            run_id="b001-r01-base",
            window_id="inter",
            target_url="http://web-w2.tenant-a.svc.cluster.local/",
            qps=60,
            connections=8,
            duration_seconds=120,
        )
        self.assertEqual(manifest["apiVersion"], "batch/v1")
        self.assertEqual(manifest["kind"], "Job")
        self.assertEqual(manifest["metadata"]["name"], "fortio-b001-r01-base-inter")
        self.assertEqual(manifest["metadata"]["namespace"], "tenant-a")
        self.assertEqual(manifest["metadata"]["labels"], {"app": "fortio-client"})
        spec = manifest["spec"]
        self.assertEqual(spec["backoffLimit"], 0)
        self.assertEqual(spec["activeDeadlineSeconds"], 240)
        template = spec["template"]
        self.assertEqual(template["metadata"]["labels"]["app"], "fortio-client")
        self.assertEqual(template["metadata"]["labels"]["bench-run"], "b001-r01-base")
        self.assertEqual(template["metadata"]["labels"]["bench-window"], "inter")
        pod_spec = template["spec"]
        self.assertEqual(pod_spec["restartPolicy"], "Never")
        self.assertEqual(pod_spec["nodeSelector"], {"kubernetes.io/hostname": "worker-1"})
        container = pod_spec["containers"][0]
        self.assertEqual(container["name"], "fortio")
        self.assertEqual(container["image"], DEFAULT_FORTIO_IMAGE)
        self.assertEqual(
            container["args"],
            [
                "load",
                "-json",
                "-",
                "-qps",
                "60",
                "-c",
                "8",
                "-t",
                "120s",
                "-labels",
                "b001-r01-base-inter",
                "http://web-w2.tenant-a.svc.cluster.local/",
            ],
        )
        self.assertEqual(container["resources"]["limits"], {"cpu": "2", "memory": "1Gi"})

        for kwargs in (
            {"qps": 0},
            {"connections": 0},
            {"duration_seconds": 0},
        ):
            base = dict(
                job_name="j",
                run_id="r",
                window_id="inter",
                target_url="http://x/",
                qps=10,
                connections=2,
                duration_seconds=5,
            )
            base.update(kwargs)
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    build_fortio_job_manifest(**base)

    def test_quiescence_differences_tolerances(self) -> None:
        baseline = {
            "agent_cpu_cores_falco": 0.05,
            "agent_memory_mib_falco": 200.0,
            "node_cpu_pct_worker1": 20.0,
            "node_memory_pct_worker2": 40.0,
            "node_cpu_pct_worker3": 1.0,  # both None below, skipped
            "unknown_metric": 1.0,
        }
        within = {
            "agent_cpu_cores_falco": 0.15,  # diff 0.10 == tolerance
            "agent_memory_mib_falco": 232.0,  # diff 32 == tolerance
            "node_cpu_pct_worker1": 25.0,  # diff 5 == tolerance
            "node_memory_pct_worker2": 35.0,  # diff 5 == tolerance
            "node_cpu_pct_worker3": None,
            "unknown_metric": 99.0,
        }
        self.assertEqual(_quiescence_differences(baseline, within), [])
        drift = {
            "agent_cpu_cores_falco": 0.16,
            "agent_memory_mib_falco": 232.5,
            "node_cpu_pct_worker1": 25.1,
            "node_memory_pct_worker2": 45.1,
            "node_cpu_pct_worker3": None,
            "unknown_metric": 99.0,
        }
        reasons = _quiescence_differences(baseline, drift)
        self.assertEqual(len(reasons), 4)
        joined = " | ".join(reasons)
        for key in ("agent_cpu_cores_falco", "agent_memory_mib_falco", "node_cpu_pct_worker1", "node_memory_pct_worker2"):
            self.assertIn(key, joined)
        self.assertEqual(_quiescence_differences(None, within), [])
        self.assertEqual(_quiescence_differences(baseline, None), [])


class SubprocessRunnerTests(unittest.TestCase):
    def test_runs_command_and_captures_output(self) -> None:
        runner = SubprocessRunner(default_timeout=10)
        result = runner.run([sys.executable, "-c", "print('hello')"])
        self.assertTrue(result.ok)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "hello")
        self.assertEqual(result.argv[0], sys.executable)

    def test_missing_executable_raises_backend_unavailable(self) -> None:
        runner = SubprocessRunner(default_timeout=5)
        with self.assertRaises(BackendUnavailable) as ctx:
            runner.run(["definitely-not-a-real-executable-xyz-123"])
        self.assertIn("executable not found", str(ctx.exception))
        self.assertIsInstance(ctx.exception, BackendError)

    def test_timeout_returns_code_124(self) -> None:
        runner = SubprocessRunner(default_timeout=0.2)
        result = runner.run([sys.executable, "-c", "import time; time.sleep(5)"])
        self.assertEqual(result.returncode, 124)
        self.assertFalse(result.ok)
        self.assertIn("timed out", result.stderr)


# --------------------------------------------------------------------------
# ClusterBackend tests
# --------------------------------------------------------------------------
class ClusterBackendTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from bench.matrix import load_design

        cls.design = load_design()

    def setUp(self) -> None:
        import tempfile

        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.settings = build_settings(
            self.design,
            kind="pilot",
            data_root=self.root / "data",
            master_seed="test-seed",
            load_overrides=dict(LOADS),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def build_backend(
        self,
        harness: ClusterHarness,
        *,
        http: FakeGeneratorHTTP | None = None,
        prometheus: FakePrometheus | None = None,
        clock: FakeClock | None = None,
        **overrides: Any,
    ) -> tuple[ClusterBackend, FakeCommandRunner, FakeGeneratorHTTP, FakePrometheus, FakeClock]:
        runner = FakeCommandRunner(harness)
        http = http or FakeGeneratorHTTP()
        prometheus = prometheus or FakePrometheus()
        clock = clock or FakeClock()
        kwargs: dict[str, Any] = {
            "repo_root": self.root,
            "command_runner": runner,
            "prometheus": prometheus,
            "urlopen": http,
            "clock": clock.clock,
            "sleep": clock.sleep,
            "generator_url": "http://generator.test:8080/",
            "prometheus_url": "http://prom.test:9090",
            "ssh_user": "bench",
        }
        kwargs.update(overrides)
        backend = ClusterBackend(self.design, self.settings, **kwargs)
        return backend, runner, http, prometheus, clock


class PreflightTests(ClusterBackendTestBase):
    def test_preflight_success(self) -> None:
        harness = ClusterHarness()
        backend, runner, http, prometheus, _ = self.build_backend(harness)
        result = backend.preflight()
        self.assertEqual(
            result,
            {
                "cluster": True,
                "nodes": ["cp-1", "worker-1", "worker-2"],
                "helm": True,
                "ssh": True,
                "generator": True,
                "prometheus": True,
                "generator_url": "http://generator.test:8080",
                "prometheus_url": "http://prom.test:9090",
            },
        )
        self.assertEqual(prometheus.checked, 1)
        self.assertIn(("GET", "/healthz"), http.paths())
        self.assertEqual(runner.calls[0]["argv"], ["kubectl", "get", "nodes", "-o", "json"])

    def test_defaults_from_environment_and_constants(self) -> None:
        backend = ClusterBackend(self.design, self.settings, repo_root=self.root)
        self.assertEqual(backend.generator_url, DEFAULT_GENERATOR_URL)
        self.assertEqual(backend._prometheus.base_url, DEFAULT_PROMETHEUS_URL)
        self.assertEqual(backend.fortio_image, DEFAULT_FORTIO_IMAGE)
        self.assertEqual(DEFAULT_FORTIO_IMAGE, "fortio/fortio:1.77.0")

    def test_kubectl_failure_is_unavailable(self) -> None:
        harness = ClusterHarness()
        original = harness.handle_kubectl

        def failing(argv: list[str], rest: list[str], input_text: str | None) -> CommandResult:
            return harness.fail(argv, "The connection to the server localhost:8080 was refused")

        harness.handle_kubectl = failing  # type: ignore[method-assign]
        backend, _, _, prometheus, _ = self.build_backend(harness)
        with self.assertRaises(BackendUnavailable) as ctx:
            backend.preflight()
        self.assertIn("kubectl", str(ctx.exception))
        self.assertEqual(prometheus.checked, 0)

    def test_missing_executable_during_preflight_propagates_unavailable(self) -> None:
        harness = ClusterHarness()

        def raising(argv: list[str], input_text: str | None) -> Any:
            raise BackendUnavailable("required executable not found: kubectl")

        backend, runner, _, _, _ = self.build_backend(harness)
        backend._runner = FakeCommandRunner(raising)
        with self.assertRaises(BackendUnavailable):
            backend.preflight()

    def test_empty_node_list_is_unavailable(self) -> None:
        harness = ClusterHarness()
        harness.handle_kubectl = lambda argv, rest, input_text: harness.json(argv, {"items": []})  # type: ignore[method-assign]
        backend, _, _, _, _ = self.build_backend(harness)
        with self.assertRaises(BackendUnavailable) as ctx:
            backend.preflight()
        self.assertIn("no nodes", str(ctx.exception))

    def test_invalid_nodes_json_is_unavailable(self) -> None:
        harness = ClusterHarness()
        harness.handle_kubectl = lambda argv, rest, input_text: harness.ok(argv, "not json")  # type: ignore[method-assign]
        backend, _, _, _, _ = self.build_backend(harness)
        with self.assertRaises(BackendUnavailable) as ctx:
            backend.preflight()
        self.assertIn("invalid JSON", str(ctx.exception))

    def test_helm_ssh_generator_and_prometheus_failures(self) -> None:
        cases = [
            ("helm", {"fail_helm_version": True}, {}, "helm"),
            ("ssh", {"fail_ssh_version": True}, {}, "ssh"),
        ]
        for label, harness_attrs, http_attrs, needle in cases:
            with self.subTest(label=label):
                harness = ClusterHarness()
                for key, value in harness_attrs.items():
                    setattr(harness, key, value)
                http = FakeGeneratorHTTP()
                for key, value in http_attrs.items():
                    setattr(http, key, value)
                backend, _, _, _, _ = self.build_backend(harness, http=http)
                with self.assertRaises(BackendUnavailable) as ctx:
                    backend.preflight()
                self.assertIn(needle, str(ctx.exception).lower())

        harness = ClusterHarness()
        http = FakeGeneratorHTTP()
        http.fail_health = True
        backend, _, _, _, _ = self.build_backend(harness, http=http)
        with self.assertRaises(BackendUnavailable) as ctx:
            backend.preflight()
        self.assertIn("probe-generator", str(ctx.exception))

        harness = ClusterHarness()
        http = FakeGeneratorHTTP()
        http.unreachable = True
        backend, _, _, _, _ = self.build_backend(harness, http=http)
        with self.assertRaises(BackendUnavailable) as ctx:
            backend.preflight()
        self.assertIn("probe-generator", str(ctx.exception))

        harness = ClusterHarness()
        prometheus = FakePrometheus()
        prometheus.check_error = PrometheusError("Prometheus is unreachable")
        backend, _, _, _, _ = self.build_backend(harness, prometheus=prometheus)
        with self.assertRaises(BackendUnavailable) as ctx:
            backend.preflight()
        self.assertIn("Prometheus", str(ctx.exception))


class ReconcileAndObserveTests(ClusterBackendTestBase):
    def test_reconcile_case_invokes_script(self) -> None:
        harness = ClusterHarness()
        backend, runner, _, _, _ = self.build_backend(harness)
        backend.reconcile_case("np-falco")
        self.assertEqual(
            runner.calls[-1]["argv"],
            ["bash", str(self.root / "scripts" / "configure-case.sh"), "np-falco"],
        )
        self.assertEqual(runner.calls[-1]["timeout"], 900.0)

    def test_reconcile_case_failure_and_unknown_case(self) -> None:
        harness = ClusterHarness()
        harness_runner = FakeCommandRunner(lambda argv, input_text: harness.fail(argv, "helm upgrade failed"))
        backend, _, _, _, _ = self.build_backend(harness)
        backend._runner = harness_runner
        with self.assertRaises(BackendError) as ctx:
            backend.reconcile_case("base")
        self.assertIn("configure-case.sh base failed", str(ctx.exception))
        with self.assertRaises(KeyError):
            backend.reconcile_case("A")
        self.assertEqual(len(harness_runner.calls), 1)

    def test_observe_cluster_state_falco(self) -> None:
        harness = ClusterHarness(runtime="falco", network_policy="on")
        backend, runner, _, _, clock = self.build_backend(harness)
        state = backend.observe_cluster_state()
        self.assertEqual(state["captured_at_ns"], clock.now)
        self.assertEqual([node["name"] for node in state["nodes"]], ["cp-1", "worker-1", "worker-2"])
        self.assertEqual(len(state["pods"]), 9)
        self.assertTrue(any(pod["name"] == "falco-operator-1" for pod in state["pods"]))
        self.assertEqual(len(state["deployments"]), 7)
        self.assertEqual(state["endpoints"]["tenant-a/web-w1"], ["10.244.1.11"])
        self.assertEqual(state["network_policies"]["tenant-a"], ["allow-dns-egress", "allow-same-tenant", "default-deny-all"])
        self.assertEqual(state["network_policies"]["tenant-b"], ["allow-dns-egress", "allow-same-tenant", "default-deny-all"])
        self.assertEqual(state["tracing_policies"], [])
        self.assertTrue(state["runtime_tools"]["falco"]["healthy"])
        self.assertFalse(state["runtime_tools"]["tetragon"]["installed"])
        helm_calls = [call["argv"] for call in runner.calls if call["argv"][0] == "helm"]
        self.assertEqual(helm_calls, [["helm", "list", "-A", "-o", "json"]])
        tracing_calls = [call["argv"] for call in runner.calls if "tracingpolicies.cilium.io" in call["argv"]]
        self.assertEqual(tracing_calls, [["kubectl", "get", "tracingpolicies.cilium.io", "-o", "json"]])

    def test_observe_cluster_state_tetragon(self) -> None:
        harness = ClusterHarness(runtime="tetragon", network_policy="on")
        backend, _, _, _, _ = self.build_backend(harness)
        state = backend.observe_cluster_state()
        self.assertEqual(state["tracing_policies"], ["research-python-exec"])
        self.assertEqual(state["endpoints"]["tenant-a/web-w1"], ["10.244.1.11"])
        self.assertEqual(state["endpoints"]["tenant-b/web"], ["10.244.2.21"])
        self.assertEqual(len(state["pods"]), 8)
        self.assertTrue(state["runtime_tools"]["tetragon"]["healthy"])
        self.assertFalse(state["runtime_tools"]["falco"]["installed"])

    def test_observe_cluster_state_reports_missing_endpoint_services(self) -> None:
        harness = ClusterHarness()
        backend, _, _, _, _ = self.build_backend(harness)

        original_handle_get = harness.handle_get

        def handle_get(argv: list[str], rest: list[str]) -> CommandResult:
            if rest[1] == "endpoints":
                return harness.json(argv, {"items": []})
            return original_handle_get(argv, rest)

        harness.handle_get = handle_get  # type: ignore[method-assign]
        state = backend.observe_cluster_state()
        self.assertEqual(state["endpoints"]["tenant-a/web-w1"], [])
        self.assertEqual(state["endpoints"]["tenant-c/web"], [])

    def test_observe_cluster_state_failures(self) -> None:
        harness = ClusterHarness()
        backend, runner, _, _, _ = self.build_backend(harness)
        original_handle_kubectl = harness.handle_kubectl

        def failing_kubectl(argv: list[str], rest: list[str], input_text: str | None) -> CommandResult:
            if rest[0] == "get" and rest[1] == "networkpolicy":
                return harness.fail(argv, "forbidden", 403)
            return original_handle_kubectl(argv, rest, input_text)

        harness.handle_kubectl = failing_kubectl  # type: ignore[method-assign]
        with self.assertRaises(BackendError) as ctx:
            backend.observe_cluster_state()
        self.assertIn("kubectl get networkpolicy -A failed", str(ctx.exception))

        harness2 = ClusterHarness()
        harness2.handle_helm = lambda argv, rest: harness2.fail(argv, "helm list failed")  # type: ignore[method-assign]
        backend2, _, _, _, _ = self.build_backend(harness2)
        with self.assertRaises(BackendError) as ctx:
            backend2.observe_cluster_state()
        self.assertIn("helm list -A failed", str(ctx.exception))

    def test_observe_cluster_state_unexpected_tracing_error(self) -> None:
        harness = ClusterHarness()
        original = harness.handle_get

        def failing_policies(argv: list[str], rest: list[str]) -> CommandResult:
            if rest[1] == "tracingpolicies.cilium.io":
                return harness.fail(argv, "forbidden", 403)
            return original(argv, rest)

        harness.handle_get = failing_policies  # type: ignore[method-assign]
        backend, _, _, _, _ = self.build_backend(harness)
        with self.assertRaises(BackendError) as ctx:
            backend.observe_cluster_state()
        self.assertIn("tracingpolicies.cilium.io", str(ctx.exception))

    def test_collect_snapshot_invokes_script_and_returns_state(self) -> None:
        harness = ClusterHarness(runtime="falco")
        backend, runner, _, _, _ = self.build_backend(harness)
        out_dir = self.root / "snapshot"
        state = backend.collect_snapshot(out_dir, run_id="b001-r01-falco", case_id="falco")
        self.assertTrue(out_dir.is_dir())
        script_calls = [call["argv"] for call in runner.calls if len(call["argv"]) > 1 and call["argv"][1].endswith("collect-snapshot.sh")]
        self.assertEqual(len(script_calls), 1)
        self.assertEqual(
            script_calls[0],
            [
                "bash",
                str(self.root / "scripts" / "collect-snapshot.sh"),
                "--out",
                str(out_dir),
                "--run-id",
                "b001-r01-falco",
                "--case-id",
                "falco",
            ],
        )
        self.assertTrue(state["runtime_tools"]["falco"]["healthy"])

    def test_collect_snapshot_script_failure(self) -> None:
        harness = ClusterHarness()

        def handler(argv: list[str], input_text: str | None) -> Any:
            if argv[0] == "bash":
                return harness.fail(argv, "snapshot failed")
            return harness(argv, input_text)

        backend, _, _, _, _ = self.build_backend(harness)
        backend._runner = FakeCommandRunner(handler)
        with self.assertRaises(BackendError) as ctx:
            backend.collect_snapshot(self.root / "snap", run_id="r", case_id="base")
        self.assertIn("collect-snapshot.sh failed", str(ctx.exception))

    def test_connectivity_probes(self) -> None:
        harness = ClusterHarness()

        def handler(argv: list[str], input_text: str | None) -> Any:
            if argv[0] == "bash":
                out_path = Path(argv[argv.index("--out") + 1])
                payload = {"probes": [{"id": "in-tenant-fortio-web-w1", "observed": "allowed"}], "dns": {}}
                out_path.write_text(json.dumps(payload), encoding="utf-8")
                return CommandResult(tuple(argv), 0, "", "")
            return harness(argv, input_text)

        backend, _, _, _, _ = self.build_backend(harness)
        script_runner = FakeCommandRunner(handler)
        backend._runner = script_runner
        payload = backend.run_connectivity_probes("np")
        self.assertEqual(payload["probes"][0]["observed"], "allowed")
        argv = script_runner.calls[-1]["argv"]
        self.assertEqual(argv[:2], ["bash", str(self.root / "scripts" / "run-network-tests.sh")])
        self.assertEqual(argv[2:4], ["--case-id", "np"])
        self.assertEqual(argv[4], "--out")

    def test_connectivity_probe_error_paths(self) -> None:
        harness = ClusterHarness()

        def make_backend_with(script_behavior: Callable[[list[str]], Any]) -> tuple[ClusterBackend, FakeCommandRunner]:
            runner = FakeCommandRunner(lambda argv, input_text: script_behavior(argv))
            backend = ClusterBackend(
                self.design,
                self.settings,
                repo_root=self.root,
                command_runner=runner,
                prometheus=FakePrometheus(),
                urlopen=FakeGeneratorHTTP(),
            )
            return backend, runner

        backend, _ = make_backend_with(lambda argv: CommandResult(tuple(argv), 1, "", "script boom"))
        with self.assertRaises(BackendError) as ctx:
            backend.run_connectivity_probes("base")
        self.assertIn("run-network-tests.sh failed", str(ctx.exception))

        backend, _ = make_backend_with(lambda argv: CommandResult(tuple(argv), 0, "", ""))
        with self.assertRaises(BackendError) as ctx:
            backend.run_connectivity_probes("base")
        self.assertIn("did not write G2 evidence", str(ctx.exception))

        def invalid_json(argv: list[str]) -> Any:
            Path(argv[argv.index("--out") + 1]).write_text("{not json", encoding="utf-8")
            return CommandResult(tuple(argv), 0, "", "")

        backend, _ = make_backend_with(invalid_json)
        with self.assertRaises(ValueError) as ctx:
            backend.run_connectivity_probes("base")
        self.assertIn("invalid JSON", str(ctx.exception))

        def non_object(argv: list[str]) -> Any:
            Path(argv[argv.index("--out") + 1]).write_text("[1, 2]", encoding="utf-8")
            return CommandResult(tuple(argv), 0, "", "")

        backend, _ = make_backend_with(non_object)
        with self.assertRaises(ValueError) as ctx:
            backend.run_connectivity_probes("base")
        self.assertIn("JSON object", str(ctx.exception))


class ValidityProbeTests(ClusterBackendTestBase):
    def test_validity_probes_falco(self) -> None:
        harness = ClusterHarness(runtime="falco")
        harness.validity_lines = [
            {
                "run_id": "b001-r01-falco",
                "seq": seq,
                "nonce": f"valid-b001-r01-falco-{seq}",
                "status": "emitted",
                "emit_before_ns": BASE_NS + seq * 1_000_000_000,
            }
            for seq in range(3)
        ]
        http = FakeGeneratorHTTP()
        http.validity_polls_before_done = 1
        clock = FakeClock(BASE_NS)
        backend, runner, _, _, _ = self.build_backend(harness, http=http, clock=clock)
        result = backend.run_validity_probes("falco", run_id="b001-r01-falco", count=3, interval_s=0.5)

        self.assertEqual(result["tool"], "falco")
        self.assertTrue(result["tool_healthy"])
        self.assertEqual(result["tool_errors"], [])
        self.assertEqual(len(result["emitted"]), 3)
        self.assertEqual(result["tool_events"], harness.tool_logs_lines)

        # Generator received the validity request and was stopped afterwards.
        run_requests = [payload for method, path, payload in http.requests if method == "POST" and path == "/run"]
        self.assertEqual(
            run_requests,
            [{"mode": "validity", "run_id": "b001-r01-falco", "count": 3, "interval_s": 0.5}],
        )
        self.assertEqual(http.state, "idle")
        self.assertEqual(clock.sleeps, [0.5])

        exec_calls = [call["argv"] for call in runner.calls if call["argv"][0] == "kubectl" and call["argv"][1] == "exec"]
        self.assertEqual(len(exec_calls), 1)
        self.assertEqual(exec_calls[0][-2:], ["cat", "/var/log/probe-generator/validity-b001-r01-falco.jsonl"])

        # Tool logs are fetched from the falco pods with a since-time just before the request.
        expected_since = (
            datetime.fromtimestamp((BASE_NS - 5_000_000_000) / 1e9, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        logs_calls = [call["argv"] for call in runner.calls if call["argv"][0] == "kubectl" and call["argv"][1] == "logs"]
        self.assertEqual(
            logs_calls,
            [
                [
                    "kubectl",
                    "logs",
                    "-n",
                    "falco",
                    "falco-pod-1",
                    "-c",
                    "falco",
                    f"--since-time={expected_since}",
                    "--tail=-1",
                ]
            ],
        )

    def test_validity_probes_unhealthy_tool_and_log_failure(self) -> None:
        harness = ClusterHarness(runtime="falco")
        harness.falco_ready = 2
        harness.validity_lines = []
        http = FakeGeneratorHTTP()
        http.validity_polls_before_done = 0
        backend, _, _, _, _ = self.build_backend(harness, http=http)
        result = backend.run_validity_probes("falco", run_id="r1", count=1, interval_s=1.0)
        self.assertFalse(result["tool_healthy"])
        self.assertTrue(any("2/3" in error for error in result["tool_errors"]))
        self.assertEqual(result["emitted"], [])

        # A failing tool-log collection marks the tool unhealthy but does not raise.
        harness2 = ClusterHarness(runtime="falco")
        http2 = FakeGeneratorHTTP()
        http2.validity_polls_before_done = 0
        backend2, runner2, _, _, _ = self.build_backend(harness2, http=http2)

        def handler(argv: list[str], input_text: str | None) -> Any:
            if argv[0] == "kubectl" and len(argv) > 1 and argv[1] == "logs":
                return harness2.fail(argv, "logs unavailable")
            return harness2(argv, input_text)

        backend2._runner = FakeCommandRunner(handler)
        result2 = backend2.run_validity_probes("falco", run_id="r2", count=1, interval_s=1.0)
        self.assertFalse(result2["tool_healthy"])
        self.assertTrue(any("logs unavailable" in error for error in result2["tool_errors"]))

    def test_validity_probes_reject_non_runtime_case(self) -> None:
        harness = ClusterHarness()
        backend, runner, http, _, _ = self.build_backend(harness)
        with self.assertRaises(ValueError):
            backend.run_validity_probes("base", run_id="r", count=1, interval_s=1.0)
        self.assertEqual(runner.calls, [])
        self.assertEqual(http.requests, [])

    def test_validity_probes_fail_when_generator_rejects_or_log_missing(self) -> None:
        harness = ClusterHarness(runtime="falco")
        http = FakeGeneratorHTTP()
        http.reject_runs = True
        backend, _, _, _, _ = self.build_backend(harness, http=http)
        with self.assertRaises(BackendError) as ctx:
            backend.run_validity_probes("falco", run_id="r", count=1, interval_s=1.0)
        self.assertIn("rejected", str(ctx.exception))

        harness2 = ClusterHarness(runtime="falco")
        harness2.missing_log_paths = {"validity-"}
        http2 = FakeGeneratorHTTP()
        http2.validity_polls_before_done = 0
        backend2, _, _, _, _ = self.build_backend(harness2, http=http2)
        with self.assertRaises(BackendError) as ctx:
            backend2.run_validity_probes("falco", run_id="r3", count=1, interval_s=1.0)
        self.assertIn("validity-r3.jsonl", str(ctx.exception))


class WindowExecutionTests(ClusterBackendTestBase):
    def make_spec(self, case_id: str = "base", *, window_id: str = "inter", warmup: float = 60.0, measurement: float = 120.0) -> WindowSpec:
        inter = window_id == "inter"
        return WindowSpec(
            run_id=f"b001-r01-{case_id}",
            block_id="block-001",
            case_id=case_id,
            window_id=window_id,
            topology="inter-node" if inter else "intra-node",
            target_url="http://web-w2.tenant-a.svc.cluster.local/" if inter else "http://web-w1.tenant-a.svc.cluster.local/",
            qps_target=60.0 if inter else 40.0,
            connections=8 if inter else 4,
            event_rate_target=10.0,
            warmup_seconds=warmup,
            measurement_seconds=measurement,
            order_in_run=1,
        )

    def test_run_window_base_full_sequence(self) -> None:
        harness = ClusterHarness(runtime="none")
        harness.generator_lines = [
            {
                "run_id": "b001-r01-base",
                "block_id": "block-001",
                "case_id": "base",
                "window_id": "inter",
                "seq": 0,
                "nonce": "evt-b001-r01-base-inter-0",
                "status": "emitted",
                "emit_before_ns": BASE_NS,
            }
        ]
        clock = FakeClock()
        prometheus = FakePrometheus()
        backend, runner, http, _, _ = self.build_backend(harness, clock=clock, prometheus=prometheus)
        spec = self.make_spec("base")
        window_path = self.root / "run" / "inter"
        evidence = backend.run_window(spec, window_path)

        # Warm-up then measurement Jobs applied, measured and deleted in order.
        self.assertEqual(
            [manifest["metadata"]["name"] for manifest in harness.applied],
            ["fortio-b001-r01-base-inter-warmup", "fortio-b001-r01-base-inter"],
        )
        warmup_manifest, measurement_manifest = harness.applied
        self.assertEqual(warmup_manifest["spec"]["template"]["spec"]["containers"][0]["args"][7:9], ["-t", "60s"])
        self.assertEqual(measurement_manifest["spec"]["template"]["spec"]["containers"][0]["args"][7:9], ["-t", "120s"])
        measurement_args = measurement_manifest["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertEqual(measurement_args[measurement_args.index("-qps") + 1], "60")
        self.assertEqual(measurement_args[measurement_args.index("-c") + 1], "8")
        self.assertEqual(measurement_args[-1], "http://web-w2.tenant-a.svc.cluster.local/")
        self.assertEqual(
            harness.deleted_jobs,
            ["fortio-b001-r01-base-inter-warmup", "fortio-b001-r01-base-inter"],
        )

        # Generator stream: warm-up, stop, measurement, stop, final safety stop.
        runs = [(payload["mode"], payload["window_id"], payload["rate"]) for method, path, payload in http.requests if method == "POST" and path == "/run"]
        self.assertEqual(
            runs,
            [
                ("stream", "inter-warmup", 10.0),
                ("stream", "inter", 10.0),
            ],
        )
        first_run_payload = [payload for method, path, payload in http.requests if method == "POST" and path == "/run"][0]
        self.assertEqual(
            first_run_payload,
            {
                "mode": "stream",
                "run_id": "b001-r01-base",
                "block_id": "block-001",
                "case_id": "base",
                "window_id": "inter-warmup",
                "topology": "inter-node",
                "rate": 10.0,
            },
        )
        stops = [index for index, (method, path, _) in enumerate(http.requests) if method == "POST" and path == "/stop"]
        self.assertEqual(len(stops), 3)
        for stop_index in stops:
            self.assertLess(stop_index, len(http.requests))

        # Timing: warm-up sleep, measurement sleep, detection settle, Prometheus ingest wait.
        self.assertEqual(clock.sleeps, [60.0, 120.0, 1.0, 2.5])
        self.assertEqual(evidence["started_at_ns"], BASE_NS + int(60.0 * 1e9))
        self.assertEqual(evidence["ended_at_ns"], BASE_NS + int((60.0 + 120.0 + 1.0) * 1e9))
        self.assertEqual(evidence["warmup"], {"ok": True, "duration_s": 60.0, "window_id": "inter-warmup"})

        # Fortio result parsed from the Job pod logs.
        self.assertIsNotNone(evidence["fortio_document"])
        self.assertIsNone(evidence["fortio_error"])
        self.assertEqual(evidence["fortio_document"]["DurationHistogram"]["Count"], 7200)
        self.assertEqual(
            evidence["fortio_pod"],
            {
                "name": "fortio-b001-r01-base-inter-pod",
                "node": "worker-1",
                "pod_ip": "10.244.1.99",
                "cpu_limit_cores": 2.0,
                "job": "fortio-b001-r01-base-inter",
            },
        )

        # Generator log is read via kubectl exec after the window closed.
        self.assertEqual(len(evidence["generator_records"]), 1)
        self.assertEqual(evidence["generator_records"][0]["nonce"], "evt-b001-r01-base-inter-0")
        exec_calls = [call["argv"] for call in runner.calls if call["argv"][0] == "kubectl" and call["argv"][1] == "exec"]
        self.assertEqual(
            exec_calls,
            [
                [
                    "kubectl",
                    "exec",
                    "-n",
                    "tenant-a",
                    "probe-generator-abc",
                    "--",
                    "cat",
                    "/var/log/probe-generator/stream-b001-r01-base-inter.jsonl",
                ]
            ],
        )
        self.assertEqual(evidence["tool_events"], [])

        # Chrony collected at start and end for every orchestrator node.
        self.assertEqual(
            evidence["chrony"],
            {
                "start": {"cp-1": 1.0, "worker-1": -2.0, "worker-2": -0.5},
                "end": {"cp-1": 1.0, "worker-1": -2.0, "worker-2": -0.5},
            },
        )
        ssh_calls = [call["argv"] for call in runner.calls if call["argv"][0] == "ssh"]
        self.assertEqual(len(ssh_calls), 6)
        self.assertEqual(
            ssh_calls[0],
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "bench@cp-1", "chronyc tracking"],
        )
        self.assertEqual([call[-2] for call in ssh_calls], ["bench@cp-1", "bench@worker-1", "bench@worker-2"] * 2)

        # Headroom evidence from Prometheus.
        self.assertEqual(
            evidence["headroom"],
            {
                "fortio_cpu_cores": 0.30,
                "fortio_cpu_limit_cores": 2.0,
                "fortio_throttled_periods": 0,
                "generator_cpu_cores": 0.10,
                "generator_cpu_limit_cores": 0.5,
            },
        )
        self.assertEqual(set(evidence["metrics"]), set(build_window_metric_queries(120.0)))
        self.assertTrue(all(value is not None for value in evidence["metrics"].values()))
        self.assertEqual(
            set(evidence["supporting_metrics"]), set(build_supporting_metric_queries(120.0))
        )
        self.assertEqual(len(evidence["supporting_metrics"]), 8)
        self.assertTrue(
            all(value is not None for value in evidence["supporting_metrics"].values())
        )
        metric_at = evidence["started_at_ns"] / 1e9 + 120.0
        self.assertEqual(evidence["metrics_at_epoch"], metric_at)

        # Prometheus: 10 baseline instant + 10 window metrics + 3 headroom + 8
        # supporting stability queries, all window-era queries at metric_at.
        self.assertEqual(len(prometheus.queries), 31)
        self.assertEqual(
            [expression for expression, _ in prometheus.queries[10:20]],
            list(build_window_metric_queries(120.0).values()),
        )
        self.assertEqual(
            [expression for expression, _ in prometheus.queries[23:]],
            list(build_supporting_metric_queries(120.0).values()),
        )
        for expression, at in prometheus.queries[10:]:
            self.assertEqual(at, metric_at)
        for expression, at in prometheus.queries[:10]:
            self.assertEqual(at, BASE_NS / 1e9)

        # No runtime tool logs are collected for base: only the Fortio Job pod log.
        logs_calls = [call["argv"] for call in runner.calls if call["argv"][0] == "kubectl" and call["argv"][1] == "logs"]
        self.assertEqual(len(logs_calls), 1)
        self.assertEqual(logs_calls[0][3], "tenant-a")
        self.assertEqual(logs_calls[0][4], "fortio-b001-r01-base-inter-pod")

    def test_run_window_runtime_case_collects_tool_logs(self) -> None:
        harness = ClusterHarness(runtime="falco")
        harness.generator_lines = []
        backend, runner, _, _, _ = self.build_backend(harness)
        spec = self.make_spec("falco")
        evidence = backend.run_window(spec, self.root / "window")
        self.assertEqual(evidence["tool_events"], harness.tool_logs_lines)
        logs_calls = [call["argv"] for call in runner.calls if call["argv"][0] == "kubectl" and call["argv"][1] == "logs"]
        self.assertEqual(len(logs_calls), 2)
        # One call reads the Fortio Job pod log, the other the Falco agent log.
        fortio_log_calls = [argv for argv in logs_calls if argv[3] == "tenant-a"]
        falco_log_calls = [argv for argv in logs_calls if argv[3] == "falco"]
        self.assertEqual(len(fortio_log_calls), 1)
        self.assertEqual(fortio_log_calls[0][4], "fortio-b001-r01-falco-inter-pod")
        self.assertEqual(len(falco_log_calls), 1)
        self.assertEqual(falco_log_calls[0][4:7], ["falco-pod-1", "-c", "falco"])
        self.assertTrue(falco_log_calls[0][7].startswith("--since-time="))
        self.assertTrue(falco_log_calls[0][7].endswith("Z"))
        self.assertEqual(falco_log_calls[0][8], "--tail=-1")

    def test_run_window_missing_fortio_json_reports_error(self) -> None:
        harness = ClusterHarness()
        harness.default_fortio_logs = "some log without json\n"
        backend, _, _, _, _ = self.build_backend(harness)
        evidence = backend.run_window(self.make_spec("base"), self.root / "window")
        self.assertIsNone(evidence["fortio_document"])
        self.assertIn("without a JSON result", evidence["fortio_error"])

    def test_run_window_fortio_job_failed_returns_error_instead_of_raising(self) -> None:
        harness = ClusterHarness()
        harness.job_status_overrides["=fortio-b001-r01-base-inter"] = "failed"
        backend, _, _, _, _ = self.build_backend(harness)
        evidence = backend.run_window(self.make_spec("base"), self.root / "window")
        self.assertIsNotNone(evidence["fortio_document"])
        self.assertIsNone(evidence["fortio_error"])

        # A failed Job whose pod logged no JSON result is reported, not raised.
        harness2 = ClusterHarness()
        harness2.job_status_overrides["=fortio-b001-r01-base-inter"] = "failed"
        harness2.default_fortio_logs = "fortio crashed\n"
        backend2, _, _, _, _ = self.build_backend(harness2)
        evidence2 = backend2.run_window(self.make_spec("base"), self.root / "window2")
        self.assertIsNone(evidence2["fortio_document"])
        self.assertIn("ended failed", evidence2["fortio_error"])
        self.assertIn("fortio-b001-r01-base-inter", evidence2["fortio_error"])
        self.assertIn("fortio-b001-r01-base-inter", harness2.deleted_jobs)

    def test_warmup_job_failure_raises_and_cleans_up(self) -> None:
        harness = ClusterHarness()
        harness.job_status_overrides["-warmup"] = "failed"
        harness.default_fortio_logs = "fortio crashed\n"
        harness.pods_missing_for_jobs = False
        # The job is failed; its pod never reaches Running.
        backend, runner, http, _, clock = self.build_backend(harness)
        with mock.patch.object(cluster, "JOB_GRACE_SECONDS", 0.0):
            original_handle_get = harness.handle_get

            def handle_get(argv: list[str], rest: list[str]) -> CommandResult:
                if rest[1] == "pods" and "-l" in rest and rest[rest.index("-l") + 1].startswith("job-name="):
                    return harness.json(argv, {"items": []})
                return original_handle_get(argv, rest)

            harness.handle_get = handle_get  # type: ignore[method-assign]
            with self.assertRaises(BackendError) as ctx:
                backend.run_window(self.make_spec("base"), self.root / "window")
        message = str(ctx.exception)
        self.assertIn("Fortio Job", message)
        self.assertIn("failed before its pod started running", message)
        self.assertIn("fortio-b001-r01-base-inter-warmup", harness.deleted_jobs)
        self.assertEqual(len([r for r in http.requests if r[1] == "/stop"]), 1)
        self.assertFalse(any(name.endswith("-inter") for name in harness.jobs))

    def test_measurement_pod_timeout_raises_and_deletes_job(self) -> None:
        harness = ClusterHarness()
        backend, runner, http, _, clock = self.build_backend(harness)
        original_handle_get = harness.handle_get

        # Warm-up succeeds; the measurement Job's pod never starts and its Job
        # never completes.
        def handle_get(argv: list[str], rest: list[str]) -> CommandResult:
            if rest[1] == "pods" and "-l" in rest:
                selector = rest[rest.index("-l") + 1]
                if selector.startswith("job-name=") and "warmup" not in selector:
                    return harness.json(argv, {"items": []})
                return original_handle_get(argv, rest)
            if rest[1] == "job" and not rest[2].endswith("-warmup"):
                return harness.json(argv, {"status": {}})  # still running
            return original_handle_get(argv, rest)

        harness.handle_get = handle_get  # type: ignore[method-assign]
        with mock.patch.object(cluster, "POD_START_TIMEOUT_SECONDS", 0.0):
            with self.assertRaises(BackendError) as ctx:
                backend.run_window(self.make_spec("base"), self.root / "window")
        self.assertIn("did not reach Running", str(ctx.exception))
        self.assertEqual(
            harness.deleted_jobs,
            ["fortio-b001-r01-base-inter-warmup", "fortio-b001-r01-base-inter"],
        )
        self.assertEqual(harness.jobs, {})
        self.assertTrue(any(method == "POST" and path == "/stop" for method, path, _ in http.requests))

    def test_run_window_intra_uses_intra_target(self) -> None:
        harness = ClusterHarness()
        backend, runner, http, _, clock = self.build_backend(harness)
        evidence = backend.run_window(self.make_spec("base", window_id="intra"), self.root / "window")
        self.assertIsNotNone(evidence["fortio_document"])
        self.assertIsNone(evidence["fortio_error"])
        # Fortio/throttled default 0 and the intra target URL is used.
        manifest = harness.applied[-1]
        args = manifest["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertEqual(args[-1], "http://web-w1.tenant-a.svc.cluster.local/")
        self.assertEqual(args[args.index("-qps") + 1], "40")
        self.assertEqual(args[args.index("-c") + 1], "4")
        self.assertEqual(manifest["metadata"]["name"], "fortio-b001-r01-base-intra")
        exec_calls = [call["argv"] for call in runner.calls if call["argv"][0] == "kubectl" and call["argv"][1] == "exec"]
        self.assertEqual(exec_calls[0][-1], "/var/log/probe-generator/stream-b001-r01-base-intra.jsonl")

    def test_generator_stop_failure_is_suppressed_in_cleanup(self) -> None:
        harness = ClusterHarness()
        http = FakeGeneratorHTTP()
        http.fail_stop = True
        backend, runner, _, _, clock = self.build_backend(harness, http=http)
        with self.assertRaises(BackendError) as ctx:
            backend.run_window(self.make_spec("base"), self.root / "window")
        self.assertIn("POST http://generator.test:8080/stop failed with HTTP 500", str(ctx.exception))
        # The first stop fails inside the window, the cleanup stop also fails
        # and is suppressed; the warm-up Job is still deleted.
        stop_requests = [request for request in http.requests if request[1] == "/stop"]
        self.assertEqual(len(stop_requests), 2)
        self.assertEqual(harness.deleted_jobs, ["fortio-b001-r01-base-inter-warmup"])
        self.assertEqual(harness.jobs, {})
        self.assertEqual(
            [manifest["metadata"]["name"] for manifest in harness.applied],
            ["fortio-b001-r01-base-inter-warmup"],
        )

    def test_quiet_chrony_failure_yields_none_offsets(self) -> None:
        harness = ClusterHarness()
        harness.ssh_fail_nodes = {"worker-2"}
        backend, _, _, _, _ = self.build_backend(harness)
        evidence = backend.run_window(self.make_spec("base", window_id="intra"), self.root / "window")
        self.assertEqual(evidence["chrony"]["start"], {"cp-1": 1.0, "worker-1": -2.0, "worker-2": None})
        self.assertEqual(evidence["chrony"]["end"], {"cp-1": 1.0, "worker-1": -2.0, "worker-2": None})


class QuiescenceAndCooldownTests(ClusterBackendTestBase):
    def test_wait_quiescence_stabilizes_immediately(self) -> None:
        harness = ClusterHarness()
        clock = FakeClock()
        backend, runner, http, prometheus, _ = self.build_backend(harness, clock=clock)
        backend._quiescence_baseline = backend._sample_stabilization_metrics()
        self.assertEqual(len(prometheus.queries), 10)
        result = backend.wait_quiescence(quiescence_seconds=60.0, max_wait_seconds=180.0)
        self.assertTrue(result["stabilized"])
        self.assertIsNone(result["reason"])
        self.assertTrue(result["metrics_checked"])
        self.assertAlmostEqual(result["waited_seconds"], 60.0)
        self.assertEqual(clock.sleeps, [60.0])
        self.assertEqual(len(prometheus.queries), 20)

    def test_wait_quiescence_waits_for_jobs_and_generator(self) -> None:
        harness = ClusterHarness()
        harness.active_jobs_script = [["fortio-stale"], []]
        http = FakeGeneratorHTTP()
        http.state = "streaming"
        clock = FakeClock()
        backend, runner, _, _, _ = self.build_backend(harness, http=http, clock=clock)
        backend._quiescence_baseline = backend._sample_stabilization_metrics()
        result = backend.wait_quiescence(quiescence_seconds=0.0, max_wait_seconds=180.0)
        self.assertTrue(result["stabilized"], result["reason"])
        # First check: generator streaming and a stale job -> stop generator, wait 5s.
        # Second check: generator idle (POST /stop) and no jobs -> stabilized.
        self.assertEqual(clock.sleeps, [5.0])
        self.assertIn(("POST", "/stop"), http.paths())
        self.assertTrue(result["observed"]["generator_idle"])

    def test_wait_quiescence_timeout_reports_reasons(self) -> None:
        harness = ClusterHarness()
        harness.active_jobs_script = None  # always returns current jobs
        http = FakeGeneratorHTTP()
        clock = FakeClock()
        backend, _, _, _, _ = self.build_backend(harness, http=http, clock=clock)
        backend._quiescence_baseline = backend._sample_stabilization_metrics()
        # Simulate a persistent job by keeping one applied and blocking its deletion.
        harness.jobs["fortio-stuck"] = "running"
        harness.delete_failure = False
        result = backend.wait_quiescence(quiescence_seconds=0.0, max_wait_seconds=10.0)
        self.assertFalse(result["stabilized"])
        self.assertIn("Fortio Jobs still present", result["reason"])
        self.assertIn("fortio-stuck", result["reason"])
        self.assertEqual(clock.sleeps, [5.0, 5.0])
        self.assertAlmostEqual(result["waited_seconds"], 10.0)

    def test_wait_quiescence_metric_drift_blocks(self) -> None:
        harness = ClusterHarness()
        clock = FakeClock()
        state = {"drift": False}

        def value_fn(expression: str) -> float:
            if state["drift"] and 'pod=~"falco-' in expression and "container_cpu_usage_seconds_total" in expression:
                return 0.30  # baseline 0.05 -> diff 0.25 > 0.10
            return sample_metric_value(expression)

        prometheus = FakePrometheus(value_fn)
        backend, _, _, _, _ = self.build_backend(harness, clock=clock, prometheus=prometheus)
        backend._quiescence_baseline = backend._sample_stabilization_metrics()
        state["drift"] = True
        result = backend.wait_quiescence(quiescence_seconds=0.0, max_wait_seconds=5.0)
        self.assertFalse(result["stabilized"])
        self.assertIn("agent_cpu_cores_falco", result["reason"])
        self.assertEqual(clock.sleeps, [5.0])

    def test_wait_quiescence_missing_baseline_fails(self) -> None:
        harness = ClusterHarness()
        clock = FakeClock()
        backend, _, _, _, _ = self.build_backend(harness, clock=clock)
        backend._quiescence_baseline = None
        result = backend.wait_quiescence(quiescence_seconds=0.0, max_wait_seconds=180.0)
        self.assertFalse(result["stabilized"])
        self.assertIn("baseline", result["reason"])
        self.assertFalse(result["metrics_checked"])
        self.assertEqual(clock.sleeps, [])

    def test_cooldown_sleeps_and_stops_active_stream(self) -> None:
        harness = ClusterHarness()
        http = FakeGeneratorHTTP()
        clock = FakeClock()
        backend, _, _, _, _ = self.build_backend(harness, http=http, clock=clock)
        backend.cooldown(30.0)
        self.assertEqual(clock.sleeps, [30.0])
        self.assertEqual(http.requests, [("GET", "/status", None)])
        self.assertEqual(http.state, "idle")

        http2 = FakeGeneratorHTTP()
        http2.state = "streaming"
        clock2 = FakeClock()
        backend2, _, _, _, _ = self.build_backend(harness, http=http2, clock=clock2)
        backend2.cooldown(0.0)
        self.assertEqual(http2.state, "idle")
        self.assertIn(("POST", "/stop"), http2.paths())
        self.assertEqual(clock2.sleeps, [])


if __name__ == "__main__":
    unittest.main()
