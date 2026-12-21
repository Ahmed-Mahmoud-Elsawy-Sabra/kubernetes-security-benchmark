"""Tests for the probe-generator HTTP service (manifests/workloads/probe-generator).

An ephemeral ``GeneratorHTTPServer`` is bound to 127.0.0.1 on port 0 with the
current Python interpreter as the spawned binary and a temporary log directory.
No Kubernetes cluster or network access is required.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable
from unittest import mock

GENERATOR_PATH = (
    Path(__file__).resolve().parents[1]
    / "manifests"
    / "workloads"
    / "probe-generator"
    / "probe_generator.py"
)


def _load_generator_module():
    spec = importlib.util.spec_from_file_location("probe_generator_under_test", GENERATOR_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


pg = _load_generator_module()


class ProbeGeneratorHTTPTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.log_dir = Path(self.tmp.name) / "logs"
        self.config = pg.GeneratorConfig(
            host="127.0.0.1",
            port=0,
            log_dir=str(self.log_dir),
            python_bin=sys.executable,
            node="worker-1",
            pod_ip="10.244.0.15",
            pod_name="probe-generator-test",
            max_workers=4,
            queue_size=32,
            spawn_timeout=10.0,
        )
        self.server = pg.create_server(self.config)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        self.thread.start()

    def tearDown(self) -> None:
        try:
            self.server.generator.stop()
            self._wait_for(lambda s: s["state"] == "idle" and s["done"], timeout=10.0)
        finally:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=5.0)
            self.tmp.cleanup()

    # -- helpers --------------------------------------------------------
    def _request(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        raw: bytes | None = None,
    ) -> tuple[int, dict[str, Any]]:
        data: bytes | None = None
        headers: dict[str, str] = {}
        if raw is not None:
            data = raw
            headers["Content-Type"] = "application/json"
        elif payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.base_url + path, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                body = response.read().decode("utf-8")
                return response.status, json.loads(body)
        except urllib.error.HTTPError as exc:
            code = exc.code
            try:
                body = exc.read().decode("utf-8")
            finally:
                exc.close()
            return code, json.loads(body)

    def _status(self) -> dict[str, Any]:
        code, body = self._request("GET", "/status")
        self.assertEqual(code, 200)
        self.assertIs(body["ok"], True)
        return body

    def _wait_for(
        self,
        predicate: Callable[[dict[str, Any]], bool],
        *,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        last: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            last = self._status()
            if predicate(last):
                return last
            time.sleep(0.03)
        self.fail(f"condition not met within {timeout}s; last status: {last}")

    def _read_log(self, filename: str) -> list[dict[str, Any]]:
        path = self.log_dir / filename
        self.assertTrue(path.is_file(), f"missing generator log {path}")
        lines = path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def _stream_payload(self, **overrides: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "mode": "stream",
            "run_id": "run1",
            "block_id": "b001",
            "case_id": "base",
            "window_id": "inter",
            "topology": "inter-node",
            "rate": 20.0,
        }
        payload.update(overrides)
        return payload

    # -- tests ----------------------------------------------------------
    def test_healthz_status_and_not_found(self) -> None:
        code, health = self._request("GET", "/healthz")
        self.assertEqual(code, 200)
        self.assertEqual(health, {"ok": True, "status": "ok", "state": "idle"})

        status = self._status()
        self.assertEqual(status["state"], "idle")
        self.assertEqual(status["mode"], "")
        self.assertIs(status["done"], True)
        self.assertEqual(status["run_id"], "")
        self.assertEqual(status["window_id"], "")
        self.assertEqual(status["counts"], {"emitted": 0, "skipped": 0, "failed": 0})
        self.assertEqual(status["node"], "worker-1")
        self.assertEqual(status["pod_ip"], "10.244.0.15")

        code, body = self._request("GET", "/unknown")
        self.assertEqual(code, 404)
        self.assertIs(body["ok"], False)
        code, body = self._request("POST", "/unknown", {})
        self.assertEqual(code, 404)
        self.assertIs(body["ok"], False)

    def test_stream_run_stop_and_ordered_log(self) -> None:
        code, body = self._request("POST", "/run", self._stream_payload())
        self.assertEqual(code, 200)
        self.assertIs(body["ok"], True)
        self.assertEqual(body["state"], "streaming")
        self.assertEqual(body["mode"], "stream")
        self.assertEqual(body["run_id"], "run1")
        self.assertEqual(body["window_id"], "inter")

        # The state is switched before /run responds, so the next status poll
        # can never observe idle while the stream is starting.
        status = self._status()
        self.assertEqual(status["state"], "streaming")
        self.assertEqual(status["mode"], "stream")
        self.assertIs(status["done"], False)
        self.assertEqual(status["run_id"], "run1")
        self.assertEqual(status["window_id"], "inter")

        # A second /run while streaming is rejected with 409.
        code, busy = self._request(
            "POST", "/run", self._stream_payload(window_id="intra")
        )
        self.assertEqual(code, 409)
        self.assertIs(busy["ok"], False)
        self.assertEqual(busy["status"], "busy")

        code, health = self._request("GET", "/healthz")
        self.assertEqual(code, 200)
        self.assertEqual(health["state"], "streaming")

        status = self._wait_for(lambda s: s["counts"]["emitted"] >= 2)
        self.assertEqual(status["counts"]["skipped"], 0)
        self.assertEqual(status["counts"]["failed"], 0)

        code, stop_body = self._request("POST", "/stop", {})
        self.assertEqual(code, 200)
        self.assertIs(stop_body["ok"], True)
        self.assertIn(stop_body["state"], ("stopping", "idle"))

        status = self._wait_for(lambda s: s["state"] == "idle" and s["done"] is True)
        self.assertEqual(status["run_id"], "run1")
        self.assertEqual(status["window_id"], "inter")

        # /stop is idempotent when already idle.
        code, stop_again = self._request("POST", "/stop", {})
        self.assertEqual(code, 200)
        self.assertEqual(stop_again["state"], "idle")

        records = self._read_log("stream-run1-inter.jsonl")
        self.assertGreaterEqual(len(records), 2)
        self.assertEqual([r["seq"] for r in records], list(range(1, len(records) + 1)))
        previous_scheduled = -1
        for record in records:
            for field in (
                "run_id",
                "block_id",
                "case_id",
                "window_id",
                "topology",
                "seq",
                "nonce",
                "target_rate",
                "scheduled_ns",
                "emit_before_ns",
                "emit_after_ns",
                "node",
                "pod_ip",
                "status",
            ):
                self.assertIn(field, record)
            self.assertEqual(record["run_id"], "run1")
            self.assertEqual(record["block_id"], "b001")
            self.assertEqual(record["case_id"], "base")
            self.assertEqual(record["window_id"], "inter")
            self.assertEqual(record["topology"], "inter-node")
            self.assertEqual(record["nonce"], f"evt-run1-inter-{record['seq']}")
            self.assertEqual(record["target_rate"], 20.0)
            self.assertEqual(record["node"], "worker-1")
            self.assertEqual(record["pod_ip"], "10.244.0.15")
            self.assertEqual(record["status"], "emitted")
            self.assertNotIn("reason", record)
            self.assertIsInstance(record["scheduled_ns"], int)
            self.assertGreaterEqual(record["scheduled_ns"], previous_scheduled)
            self.assertLessEqual(record["emit_before_ns"], record["emit_after_ns"])
            previous_scheduled = record["scheduled_ns"]
        self.assertEqual(status["counts"]["emitted"], len(records))
        self.assertEqual(status["counts"]["failed"], 0)
        self.assertEqual(status["counts"]["skipped"], 0)

        # After returning to idle a new stream (e.g. the next window) starts.
        code, body = self._request(
            "POST",
            "/run",
            self._stream_payload(window_id="intra", topology="intra-node", rate=10.0),
        )
        self.assertEqual(code, 200)
        self.assertEqual(body["state"], "streaming")
        self._wait_for(lambda s: s["counts"]["emitted"] >= 1)
        code, _ = self._request("POST", "/stop", {})
        self.assertEqual(code, 200)
        self._wait_for(lambda s: s["state"] == "idle" and s["done"] is True)
        second = self._read_log("stream-run1-intra.jsonl")
        self.assertTrue(second)
        self.assertEqual(second[0]["nonce"], "evt-run1-intra-1")
        self.assertEqual(second[0]["topology"], "intra-node")

    def test_invalid_payloads_are_rejected_without_starting(self) -> None:
        bad_payloads: list[Any] = [
            {},
            {"mode": "bogus"},
            self._stream_payload(block_id=None),
            self._stream_payload(block_id=""),
            self._stream_payload(case_id="base/x"),
            self._stream_payload(window_id="-bad"),
            self._stream_payload(run_id="x" * 129),
            self._stream_payload(rate=0),
            self._stream_payload(rate=-5),
            self._stream_payload(rate=True),
            self._stream_payload(rate="10"),
            self._stream_payload(topology="inter node"),
            {"mode": "validity", "run_id": "r1", "count": 0, "interval_s": 0.1},
            {"mode": "validity", "run_id": "r1", "count": "3", "interval_s": 0.1},
            {"mode": "validity", "run_id": "r1", "count": True, "interval_s": 0.1},
            {"mode": "validity", "run_id": "r1", "count": 3, "interval_s": -0.1},
            {"mode": "validity", "run_id": "r1", "count": 3, "interval_s": True},
            {"mode": "validity", "run_id": "r1", "count": 3},
            {"mode": "validity", "count": 3, "interval_s": 0.1},
            [1, 2, 3],
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                code, body = self._request("POST", "/run", payload)
                self.assertEqual(code, 400)
                self.assertIs(body["ok"], False)
                self.assertEqual(body["status"], "invalid_request")
                self.assertEqual(self._status()["state"], "idle")

        for raw in (b"{not json", b"not json at all", b"\xff\xfe"):
            with self.subTest(raw=raw):
                code, body = self._request("POST", "/run", raw=raw)
                self.assertEqual(code, 400)
                self.assertIs(body["ok"], False)
                self.assertEqual(self._status()["state"], "idle")

        self.assertFalse(self.log_dir.exists())

    def test_validity_run_completes_and_writes_log(self) -> None:
        code, body = self._request(
            "POST",
            "/run",
            {"mode": "validity", "run_id": "validrun-1", "count": 3, "interval_s": 0.02},
        )
        self.assertEqual(code, 200)
        self.assertIs(body["ok"], True)
        self.assertEqual(body["state"], "validity")
        self.assertEqual(body["mode"], "validity")
        self.assertEqual(body["window_id"], "validity")

        status = self._wait_for(
            lambda s: s["state"] == "done" and s["done"] is True, timeout=20.0
        )
        self.assertEqual(status["mode"], "validity")
        self.assertEqual(status["run_id"], "validrun-1")
        self.assertEqual(status["window_id"], "validity")

        records = self._read_log("validity-validrun-1.jsonl")
        self.assertEqual(len(records), 3)
        self.assertEqual([r["seq"] for r in records], [1, 2, 3])
        scheduled = [r["scheduled_ns"] for r in records]
        self.assertEqual(scheduled, sorted(scheduled))
        for record in records:
            self.assertEqual(record["run_id"], "validrun-1")
            self.assertEqual(record["block_id"], "")
            self.assertEqual(record["case_id"], "")
            self.assertEqual(record["window_id"], "validity")
            self.assertEqual(record["topology"], "validity")
            self.assertEqual(record["nonce"], f"valid-validrun-1-{record['seq']}")
            self.assertAlmostEqual(record["target_rate"], 50.0, places=9)
            self.assertEqual(record["status"], "emitted")
            self.assertEqual(record["node"], "worker-1")
            self.assertEqual(record["pod_ip"], "10.244.0.15")
        self.assertEqual(status["counts"], {"emitted": 3, "skipped": 0, "failed": 0})

        code, stop_body = self._request("POST", "/stop", {})
        self.assertEqual(code, 200)
        self.assertEqual(stop_body["state"], "idle")
        status = self._status()
        self.assertEqual(status["state"], "idle")
        self.assertIs(status["done"], True)

        # A stream can start after the completed validity run.
        code, body = self._request("POST", "/run", self._stream_payload())
        self.assertEqual(code, 200)
        self.assertEqual(body["state"], "streaming")
        self._request("POST", "/stop", {})
        self._wait_for(lambda s: s["state"] == "idle" and s["done"] is True)

    def test_validity_run_can_be_stopped_midway(self) -> None:
        code, body = self._request(
            "POST",
            "/run",
            {"mode": "validity", "run_id": "validlong", "count": 100, "interval_s": 0.2},
        )
        self.assertEqual(code, 200)
        self.assertEqual(body["state"], "validity")
        code, stop_body = self._request("POST", "/stop", {})
        self.assertEqual(code, 200)
        self.assertIn(stop_body["state"], ("stopping", "idle"))

        status = self._wait_for(lambda s: s["state"] == "idle" and s["done"] is True)
        self.assertEqual(status["run_id"], "validlong")
        records = self._read_log("validity-validlong.jsonl")
        self.assertLess(len(records), 100)
        self.assertLessEqual(len(records), 2)
        self.assertEqual(
            [r["seq"] for r in records], list(range(1, len(records) + 1))
        )

    def test_from_env_configuration(self) -> None:
        env = {
            "PROBE_GENERATOR_HOST": "127.0.0.1",
            "PROBE_GENERATOR_PORT": "9090",
            "PROBE_GENERATOR_LOG_DIR": "/tmp/generator-test",
            "PROBE_GENERATOR_MAX_WORKERS": "8",
            "PROBE_GENERATOR_QUEUE_SIZE": "64",
            "PROBE_GENERATOR_PYTHON_BIN": sys.executable,
            "NODE_NAME": "worker-1",
            "POD_IP": "10.244.0.20",
            "POD_NAME": "probe-generator-abc",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            config = pg.GeneratorConfig.from_env()
        self.assertEqual(config.host, "127.0.0.1")
        self.assertEqual(config.port, 9090)
        self.assertEqual(config.log_dir, "/tmp/generator-test")
        self.assertEqual(config.python_bin, sys.executable)
        self.assertEqual(config.node, "worker-1")
        self.assertEqual(config.pod_ip, "10.244.0.20")
        self.assertEqual(config.pod_name, "probe-generator-abc")
        self.assertEqual(config.max_workers, 8)
        self.assertEqual(config.queue_size, 64)

        for bad in (
            {"PROBE_GENERATOR_PORT": "not-a-number"},
            {"PROBE_GENERATOR_PORT": "0"},
            {"PROBE_GENERATOR_PORT": "70000"},
            {"PROBE_GENERATOR_MAX_WORKERS": "0"},
            {"PROBE_GENERATOR_QUEUE_SIZE": "0"},
        ):
            with self.subTest(bad=bad):
                with mock.patch.dict(os.environ, bad, clear=True):
                    with self.assertRaises(ValueError):
                        pg.GeneratorConfig.from_env()

        with mock.patch.dict(os.environ, {}, clear=True):
            defaulted = pg.GeneratorConfig.from_env()
        self.assertEqual(defaulted.host, pg.DEFAULT_HOST)
        self.assertEqual(defaulted.port, pg.DEFAULT_PORT)
        self.assertEqual(defaulted.log_dir, pg.DEFAULT_LOG_DIR)
        self.assertEqual(defaulted.max_workers, pg.DEFAULT_MAX_WORKERS)
        self.assertEqual(defaulted.queue_size, pg.DEFAULT_QUEUE_SIZE)
        self.assertTrue(defaulted.node)

    def test_request_error_status_codes(self) -> None:
        self.assertEqual(pg.RequestError("x").status, 400)
        self.assertEqual(pg.RequestError("x", status=409, code="busy").code, "busy")
        with mock.patch.dict(os.environ, {}, clear=True):
            expected = (
                "/usr/local/bin/python"
                if os.path.exists("/usr/local/bin/python")
                else sys.executable
            )
            self.assertEqual(pg.default_python_bin(), expected)
        with mock.patch.dict(
            os.environ, {"PROBE_GENERATOR_PYTHON_BIN": "/custom/python"}, clear=True
        ):
            self.assertEqual(pg.default_python_bin(), "/custom/python")


if __name__ == "__main__":
    unittest.main()
