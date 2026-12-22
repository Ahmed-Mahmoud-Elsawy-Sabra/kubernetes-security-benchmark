"""Tests for bench.prometheus: HTTP client and candidate PromQL builders.

No network access: a fake ``urlopen`` serves canned Prometheus API payloads.
"""

from __future__ import annotations

import io
import json
import unittest
import urllib.error
import urllib.parse
from typing import Any

from bench import prometheus
from bench.prometheus import (
    AGENT_NAMES,
    AGENT_SELECTORS,
    CONTROL_PLANE_NAMESPACE,
    MONITOR_COMPONENTS,
    MONITOR_NAMESPACE,
    PrometheusClient,
    PrometheusError,
    agent_cpu_instant_query,
    agent_cpu_query,
    agent_memory_instant_query,
    agent_memory_query,
    build_instant_stabilization_queries,
    build_supporting_metric_queries,
    build_window_metric_queries,
    container_cpu_query,
    container_throttled_periods_query,
    control_plane_cpu_query,
    control_plane_memory_query,
    format_seconds,
    monitor_cpu_query,
    monitor_memory_query,
    node_cpu_instant_query,
    node_cpu_query,
    node_cpu_steal_query,
    node_memory_instant_query,
    node_memory_query,
)


class FakeResponse:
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

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *exc: Any) -> None:
        return None


def success_payload(result: list[dict[str, Any]]) -> dict[str, Any]:
    return {"status": "success", "data": {"resultType": "vector", "result": result}}


def scalar_payload(value: str) -> dict[str, Any]:
    return success_payload([{"metric": {}, "value": [1790000000.0, value]}])


class FakeUrlopen:
    def __init__(self, response: Any = None, *, error: Exception | None = None) -> None:
        self.response = response
        self.error = error
        self.calls: list[tuple[str, float | None]] = []

    def __call__(self, url: Any, timeout: float | None = None) -> Any:
        target = getattr(url, "full_url", url)
        self.calls.append((str(target), timeout))
        if self.error is not None:
            raise self.error
        if callable(self.response):
            return self.response(str(target))
        return self.response


class FormatSecondsTests(unittest.TestCase):
    def test_rounds_up_to_whole_seconds(self) -> None:
        self.assertEqual(format_seconds(0.01), "1s")
        self.assertEqual(format_seconds(1), "1s")
        self.assertEqual(format_seconds(1.2), "2s")
        self.assertEqual(format_seconds(60), "60s")
        self.assertEqual(format_seconds(120.0), "120s")
        self.assertEqual(format_seconds(120.001), "121s")

    def test_rejects_non_positive_or_non_finite(self) -> None:
        for value in (0, -1, float("nan"), float("inf")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    format_seconds(value)


class PrometheusClientQueryTests(unittest.TestCase):
    def test_query_builds_encoded_url_and_returns_samples(self) -> None:
        payload = scalar_payload("42.5")
        fake = FakeUrlopen(FakeResponse(payload))
        client = PrometheusClient("http://cp-1:9090/", timeout=7.5, urlopen=fake)
        result = client.query("up == 1", at=1790000000.25)
        self.assertEqual(result, payload["data"]["result"])
        self.assertEqual(len(fake.calls), 1)
        url, timeout = fake.calls[0]
        self.assertEqual(timeout, 7.5)
        parsed = urllib.parse.urlsplit(url)
        self.assertEqual(parsed.scheme, "http")
        self.assertEqual(parsed.netloc, "cp-1:9090")
        self.assertEqual(parsed.path, "/api/v1/query")
        params = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(params["query"], ["up == 1"])
        self.assertEqual(params["time"], ["1790000000.250"])

    def test_query_without_time_omits_time_parameter(self) -> None:
        fake = FakeUrlopen(FakeResponse(success_payload([])))
        client = PrometheusClient("http://cp-1:9090", urlopen=fake)
        self.assertEqual(client.query("up"), [])
        params = urllib.parse.parse_qs(urllib.parse.urlsplit(fake.calls[0][0]).query)
        self.assertNotIn("time", params)
        self.assertEqual(fake.calls[0][1], prometheus.DEFAULT_TIMEOUT_SECONDS)

    def test_query_rejects_bad_expression_or_time(self) -> None:
        client = PrometheusClient(urlopen=FakeUrlopen(FakeResponse(success_payload([]))))
        for expression in ("", "   ", None):
            with self.assertRaises(ValueError):
                client.query(expression)  # type: ignore[arg-type]
        for at in (float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                client.query("up", at=at)

    def test_query_honours_status_attribute(self) -> None:
        client = PrometheusClient(urlopen=FakeUrlopen(FakeResponse("{}", status=503)))
        with self.assertRaises(PrometheusError) as ctx:
            client.query("up")
        self.assertIn("HTTP 503", str(ctx.exception))

    def test_query_reports_http_error_with_body(self) -> None:
        error = urllib.error.HTTPError(
            "http://cp-1:9090/api/v1/query",
            400,
            "Bad Request",
            hdrs=None,  # type: ignore[arg-type]
            fp=io.BytesIO(b'{"status":"error","error":"bad query"}'),
        )
        client = PrometheusClient(urlopen=FakeUrlopen(error=error))
        with self.assertRaises(PrometheusError) as ctx:
            client.query("up")
        message = str(ctx.exception)
        self.assertIn("HTTP 400", message)
        self.assertIn("bad query", message)

    def test_query_reports_transport_failure(self) -> None:
        error = urllib.error.URLError("connection refused")
        client = PrometheusClient(urlopen=FakeUrlopen(error=error))
        with self.assertRaises(PrometheusError) as ctx:
            client.query("up")
        self.assertIn("unreachable", str(ctx.exception))
        self.assertIn("http://cp-1:9090", str(ctx.exception))

    def test_query_reports_invalid_json(self) -> None:
        client = PrometheusClient(urlopen=FakeUrlopen(FakeResponse("not json")))
        with self.assertRaises(PrometheusError) as ctx:
            client.query("up")
        self.assertIn("invalid JSON", str(ctx.exception))

    def test_query_reports_api_error_and_malformed_payloads(self) -> None:
        bad_payloads = [
            {"status": "error", "errorType": "bad_data", "error": "parse error"},
            {"status": "success"},
            {"status": "success", "data": {}},
            {"status": "success", "data": {"result": "oops"}},
            [1, 2, 3],
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                client = PrometheusClient(urlopen=FakeUrlopen(FakeResponse(payload)))
                with self.assertRaises(PrometheusError):
                    client.query("up")

    def test_query_scalar_parses_single_sample(self) -> None:
        client = PrometheusClient(urlopen=FakeUrlopen(FakeResponse(scalar_payload("3.25"))))
        self.assertEqual(client.query_scalar("vector(3.25)"), 3.25)

    def test_query_scalar_returns_none_for_empty_result(self) -> None:
        client = PrometheusClient(urlopen=FakeUrlopen(FakeResponse(success_payload([]))))
        self.assertIsNone(client.query_scalar("absent_metric"))

    def test_query_scalar_rejects_multiple_samples(self) -> None:
        payload = success_payload(
            [
                {"metric": {"pod": "a"}, "value": [1, "1"]},
                {"metric": {"pod": "b"}, "value": [1, "2"]},
            ]
        )
        client = PrometheusClient(urlopen=FakeUrlopen(FakeResponse(payload)))
        with self.assertRaises(PrometheusError) as ctx:
            client.query_scalar("up")
        self.assertIn("single-sample", str(ctx.exception))

    def test_query_scalar_rejects_non_numeric_or_malformed_values(self) -> None:
        bad_values = [
            [1, "NaN"],
            [1, "+Inf"],
            [1, "abc"],
            [1],
            [1, None],
            "not-a-list",
        ]
        for value in bad_values:
            with self.subTest(value=value):
                payload = success_payload([{"metric": {}, "value": value}])
                client = PrometheusClient(urlopen=FakeUrlopen(FakeResponse(payload)))
                with self.assertRaises(PrometheusError):
                    client.query_scalar("up")

    def test_check_succeeds_and_fails(self) -> None:
        fake = FakeUrlopen(FakeResponse(scalar_payload("1")))
        client = PrometheusClient(urlopen=fake)
        client.check()
        self.assertEqual(
            urllib.parse.parse_qs(urllib.parse.urlsplit(fake.calls[0][0]).query)["query"],
            ["vector(1)"],
        )

        for response in (
            FakeResponse(scalar_payload("0")),
            FakeResponse(success_payload([])),
        ):
            client = PrometheusClient(urlopen=FakeUrlopen(response))
            with self.assertRaises(PrometheusError):
                client.check()


class QueryBuilderTests(unittest.TestCase):
    def test_agent_selectors_cover_three_tools_and_exclude_operators(self) -> None:
        self.assertEqual(AGENT_NAMES, ("falco", "tetragon", "cilium"))
        self.assertIn('namespace="falco"', AGENT_SELECTORS["falco"])
        self.assertIn('pod!~"falco-operator-.*"', AGENT_SELECTORS["falco"])
        self.assertIn('namespace="kube-system"', AGENT_SELECTORS["tetragon"])
        self.assertIn('pod!~"tetragon-operator-.*"', AGENT_SELECTORS["tetragon"])
        self.assertIn('pod!~"cilium-operator-.*"', AGENT_SELECTORS["cilium"])
        for selector in AGENT_SELECTORS.values():
            self.assertIn('container!="POD"', selector)
            self.assertIn('container!=""', selector)

    def test_container_queries(self) -> None:
        cpu = container_cpu_query(pod="fortio-abc", namespace="tenant-a", window_seconds=120)
        self.assertIn('namespace="tenant-a", pod="fortio-abc"', cpu)
        self.assertIn("container_cpu_usage_seconds_total", cpu)
        self.assertIn("[1m]", cpu)
        self.assertIn("avg_over_time", cpu)
        self.assertIn("[120s:1s]", cpu)

        scoped = container_cpu_query(
            pod="probe-generator-abc",
            namespace="tenant-a",
            window_seconds=60.2,
            container="probe-generator",
        )
        self.assertIn('container="probe-generator"', scoped)
        self.assertIn("[61s:1s]", scoped)

        throttled = container_throttled_periods_query(
            pod="fortio-abc", namespace="tenant-a", window_seconds=120
        )
        self.assertIn("increase(container_cpu_cfs_throttled_periods_total", throttled)
        self.assertIn("[120s]", throttled)
        self.assertIn("sum(", throttled)

    def test_label_values_are_validated(self) -> None:
        for bad in ("", 'a"b', "a\\b", "a\nb", "a\rb"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    container_cpu_query(pod=bad, namespace="tenant-a", window_seconds=10)
                with self.assertRaises(ValueError):
                    node_cpu_query(bad, 10)
        with self.assertRaises(ValueError):
            agent_cpu_query("unknown-tool", 10)
        with self.assertRaises(ValueError):
            agent_memory_query("unknown-tool", 10)

    def test_agent_window_queries(self) -> None:
        for tool in AGENT_NAMES:
            with self.subTest(tool=tool):
                cpu = agent_cpu_query(tool, 120)
                self.assertIn(AGENT_SELECTORS[tool], cpu)
                self.assertIn("avg_over_time", cpu)
                self.assertIn("[120s:1s]", cpu)
                memory = agent_memory_query(tool, 120)
                self.assertIn("container_memory_working_set_bytes", memory)
                self.assertIn("/ 1048576", memory)
                self.assertIn("avg_over_time", memory)

    def test_node_window_queries_match_worker_instances(self) -> None:
        cpu = node_cpu_query("worker-1", 120)
        self.assertIn('instance=~"worker-1(:.*)?"', cpu)
        self.assertIn('mode="idle"', cpu)
        self.assertIn("node_cpu_seconds_total", cpu)
        self.assertIn("[120s:1s]", cpu)
        memory = node_memory_query("worker-2", 60)
        self.assertIn("node_memory_MemAvailable_bytes", memory)
        self.assertIn("node_memory_MemTotal_bytes", memory)
        self.assertIn('instance=~"worker-2(:.*)?"', memory)
        self.assertIn("[60s:1s]", memory)

    def test_instant_queries(self) -> None:
        for tool in AGENT_NAMES:
            cpu = agent_cpu_instant_query(tool)
            self.assertIn('[30s]', cpu)
            self.assertIn(AGENT_SELECTORS[tool], cpu)
            memory = agent_memory_instant_query(tool)
            self.assertIn("container_memory_working_set_bytes", memory)
            self.assertIn("/ 1048576", memory)
        self.assertIn('[30s]', node_cpu_instant_query("worker-1"))
        self.assertIn('mode="idle"', node_cpu_instant_query("worker-1"))
        node_memory = node_memory_instant_query("worker-2")
        self.assertIn("MemAvailable", node_memory)
        self.assertNotIn("[", node_memory)

    def test_build_window_metric_queries_covers_all_keys(self) -> None:
        queries = build_window_metric_queries(120)
        expected = {
            "agent_cpu_cores_falco",
            "agent_memory_mib_falco",
            "agent_cpu_cores_tetragon",
            "agent_memory_mib_tetragon",
            "agent_cpu_cores_cilium",
            "agent_memory_mib_cilium",
            "node_cpu_pct_worker1",
            "node_memory_pct_worker1",
            "node_cpu_pct_worker2",
            "node_memory_pct_worker2",
        }
        self.assertEqual(set(queries), expected)
        for key, query in queries.items():
            with self.subTest(key=key):
                self.assertTrue(query.strip())
                self.assertIn("avg_over_time", query)

    def test_supporting_metric_queries_cover_eight_stability_keys(self) -> None:
        queries = build_supporting_metric_queries(120)
        self.assertEqual(
            set(queries),
            {
                "node_cpu_steal_pct_worker1",
                "node_cpu_steal_pct_worker2",
                "monitor_cpu_cores_prometheus",
                "monitor_memory_mib_prometheus",
                "monitor_cpu_cores_node_exporter",
                "monitor_memory_mib_node_exporter",
                "control_plane_cpu_cores",
                "control_plane_memory_mib",
            },
        )
        self.assertEqual(len(queries), 8)
        # Supporting keys are disjoint from the ten window metric keys.
        self.assertEqual(set(queries) & set(build_window_metric_queries(120)), set())
        for key, query in queries.items():
            with self.subTest(key=key):
                self.assertIn("avg_over_time", query)
                self.assertIn("[120s:1s]", query)

    def test_node_cpu_steal_query(self) -> None:
        steal = node_cpu_steal_query("worker-1", 120)
        self.assertIn('instance=~"worker-1(:.*)?"', steal)
        self.assertIn('mode="steal"', steal)
        self.assertIn("node_cpu_seconds_total", steal)
        self.assertIn("avg(rate(", steal)
        self.assertIn("[1m]", steal)
        self.assertIn("[120s:1s]", steal)
        self.assertTrue(steal.startswith("100 * avg_over_time("))
        other = node_cpu_steal_query("worker-2", 60)
        self.assertIn('instance=~"worker-2(:.*)?"', other)
        self.assertIn("[60s:1s]", other)

    def test_monitor_and_control_plane_queries(self) -> None:
        self.assertEqual(MONITOR_NAMESPACE, "monitoring")
        self.assertEqual(set(MONITOR_COMPONENTS), {"prometheus", "node_exporter"})
        self.assertEqual(CONTROL_PLANE_NAMESPACE, "kube-system")

        cpu = monitor_cpu_query("prometheus", 120)
        self.assertIn('namespace="monitoring"', cpu)
        self.assertIn('pod=~"prometheus-.*"', cpu)
        self.assertIn('container!="POD"', cpu)
        self.assertIn('container!=""', cpu)
        self.assertIn("container_cpu_usage_seconds_total", cpu)
        memory = monitor_memory_query("node_exporter", 120)
        self.assertIn('namespace="monitoring"', memory)
        self.assertIn('pod=~"node-exporter-.*"', memory)
        self.assertIn("container_memory_working_set_bytes", memory)
        self.assertIn("/ 1048576", memory)

        cp_cpu = control_plane_cpu_query(120)
        self.assertIn('namespace="kube-system"', cp_cpu)
        self.assertIn("kube-apiserver-.*|etcd-.*|kube-controller-manager-.*|kube-scheduler-.*", cp_cpu)
        cp_memory = control_plane_memory_query(120)
        self.assertIn('namespace="kube-system"', cp_memory)
        self.assertIn("container_memory_working_set_bytes", cp_memory)

        for bad in ("", "unknown", "falco"):
            with self.subTest(component=bad):
                with self.assertRaises(ValueError):
                    monitor_cpu_query(bad, 120)
                with self.assertRaises(ValueError):
                    monitor_memory_query(bad, 120)

    def test_supporting_queries_never_reference_agent_namespaces(self) -> None:
        for key, query in build_supporting_metric_queries(120).items():
            with self.subTest(key=key):
                self.assertNotIn('namespace="falco"', query)
                if key.startswith("node_cpu_steal"):
                    self.assertNotIn("container_cpu_usage_seconds_total", query)
                else:
                    self.assertNotIn('namespace="kube-system", pod=~"falco-', query)

    def test_instant_stabilization_queries_share_keys(self) -> None:
        window = build_window_metric_queries(120)
        instant = build_instant_stabilization_queries()
        self.assertEqual(set(window), set(instant))
        for key, query in instant.items():
            with self.subTest(key=key):
                self.assertNotIn("avg_over_time", query)

    def test_generated_queries_have_balanced_delimiters(self) -> None:
        queries: list[str] = []
        for tool in AGENT_NAMES:
            queries.extend(
                [
                    agent_cpu_query(tool, 120),
                    agent_memory_query(tool, 120),
                    agent_cpu_instant_query(tool),
                    agent_memory_instant_query(tool),
                ]
            )
        for node in ("worker-1", "worker-2"):
            queries.extend(
                [
                    node_cpu_query(node, 120),
                    node_memory_query(node, 120),
                    node_cpu_instant_query(node),
                    node_memory_instant_query(node),
                ]
            )
        queries.extend(build_window_metric_queries(120).values())
        queries.extend(build_supporting_metric_queries(120).values())
        for query in queries:
            with self.subTest(query=query):
                self.assertEqual(query.count('"') % 2, 0)
                self.assertEqual(query.count("{"), query.count("}"))
                self.assertEqual(query.count("("), query.count(")"))
                self.assertEqual(query.count("["), query.count("]"))


if __name__ == "__main__":
    unittest.main()
