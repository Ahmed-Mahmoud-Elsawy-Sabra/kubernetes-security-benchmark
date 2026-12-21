#!/usr/bin/env python3
"""Probe generator HTTP service (experimental protocol §6).

Runs inside the ``probe-generator`` Deployment in ``tenant-a`` pinned to
``worker-1``. It is the only source of injected runtime events for the
benchmark: open-loop executions of ``/usr/local/bin/python -c pass <nonce>``
with an append-only JSONL emission log on node-local storage.

HTTP contract (candidate; frozen in pre-registration v1):

* ``POST /run`` stream mode::

      {"mode": "stream", "run_id": ..., "block_id": ..., "case_id": ...,
       "window_id": ..., "topology": ..., "rate": <exec/s>}

* ``POST /run`` validity mode::

      {"mode": "validity", "run_id": ..., "count": <n>, "interval_s": <s>}

* ``POST /stop`` stops the active run; ``GET /status`` returns
  ``{"state", "mode", "done", ...}``; ``GET /healthz`` is the liveness probe.

A busy generator rejects ``/run`` with HTTP 409. The state is switched before
the ``/run`` response is sent so a subsequent ``/status`` poll cannot observe
``idle`` while a run is starting.

Logs::

    <log_dir>/stream-<run_id>-<window_id>.jsonl
    <log_dir>/validity-<run_id>.jsonl

with ``log_dir`` defaulting to ``/var/log/probe-generator``.
"""

from __future__ import annotations

import json
import math
import os
import queue
import re
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
MAX_IDENTIFIER_LENGTH = 128
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8080
DEFAULT_LOG_DIR = "/var/log/probe-generator"
DEFAULT_MAX_WORKERS = 64
DEFAULT_QUEUE_SIZE = 256
DEFAULT_SPAWN_TIMEOUT_SECONDS = 10.0
MAX_REQUEST_BYTES = 1_048_576
_IDLE_STATES = frozenset({"idle", "done", "stopped", "completed"})


class RequestError(ValueError):
    """Invalid or rejected generator request."""

    def __init__(self, message: str, *, status: int = 400, code: str = "invalid_request") -> None:
        super().__init__(message)
        self.status = int(status)
        self.code = code


def default_python_bin() -> str:
    """Return the scoped interpreter path (``/usr/local/bin/python`` in the pod)."""
    override = os.environ.get("PROBE_GENERATOR_PYTHON_BIN", "").strip()
    if override:
        return override
    if os.path.exists("/usr/local/bin/python"):
        return "/usr/local/bin/python"
    return sys.executable


@dataclass(frozen=True)
class GeneratorConfig:
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    log_dir: str = DEFAULT_LOG_DIR
    python_bin: str = ""
    node: str = ""
    pod_ip: str = ""
    pod_name: str = ""
    max_workers: int = DEFAULT_MAX_WORKERS
    queue_size: int = DEFAULT_QUEUE_SIZE
    spawn_timeout: float = DEFAULT_SPAWN_TIMEOUT_SECONDS

    @classmethod
    def from_env(cls) -> "GeneratorConfig":
        env = os.environ
        try:
            port = int(env.get("PROBE_GENERATOR_PORT", str(DEFAULT_PORT)))
            max_workers = int(env.get("PROBE_GENERATOR_MAX_WORKERS", str(DEFAULT_MAX_WORKERS)))
            queue_size = int(env.get("PROBE_GENERATOR_QUEUE_SIZE", str(DEFAULT_QUEUE_SIZE)))
        except ValueError as exc:
            raise ValueError(f"invalid probe-generator environment configuration: {exc}") from exc
        if port < 1 or port > 65535:
            raise ValueError("PROBE_GENERATOR_PORT must be between 1 and 65535")
        if max_workers < 1:
            raise ValueError("PROBE_GENERATOR_MAX_WORKERS must be >= 1")
        if queue_size < 1:
            raise ValueError("PROBE_GENERATOR_QUEUE_SIZE must be >= 1")
        return cls(
            host=env.get("PROBE_GENERATOR_HOST", DEFAULT_HOST),
            port=port,
            log_dir=env.get("PROBE_GENERATOR_LOG_DIR", DEFAULT_LOG_DIR),
            python_bin=default_python_bin(),
            node=env.get("NODE_NAME") or socket.gethostname(),
            pod_ip=env.get("POD_IP", ""),
            pod_name=env.get("POD_NAME", ""),
            max_workers=max_workers,
            queue_size=queue_size,
        )

    def resolved_python_bin(self) -> str:
        return self.python_bin or default_python_bin()


def _validate_identifier(payload: Mapping[str, Any], field: str) -> str:
    value = payload.get(field)
    if value is None:
        raise RequestError(f"missing field {field!r}")
    if not isinstance(value, str):
        raise RequestError(f"field {field!r} must be a string")
    if len(value) > MAX_IDENTIFIER_LENGTH or not IDENTIFIER_RE.fullmatch(value):
        raise RequestError(
            f"field {field!r} must match {IDENTIFIER_RE.pattern} "
            f"(max {MAX_IDENTIFIER_LENGTH} chars): {value!r}"
        )
    return value


def _validate_positive_rate(payload: Mapping[str, Any], field: str) -> float:
    value = payload.get(field)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RequestError(f"field {field!r} must be a number")
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise RequestError(f"field {field!r} must be a positive finite number")
    return number


def _validate_validity_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    run_id = _validate_identifier(payload, "run_id")
    raw_count = payload.get("count")
    if isinstance(raw_count, bool) or not isinstance(raw_count, int):
        raise RequestError("field 'count' must be an integer")
    if raw_count < 1 or raw_count > 1_000_000:
        raise RequestError("field 'count' must be between 1 and 1000000")
    raw_interval = payload.get("interval_s")
    if isinstance(raw_interval, bool) or not isinstance(raw_interval, (int, float)):
        raise RequestError("field 'interval_s' must be a number")
    interval_s = float(raw_interval)
    if not math.isfinite(interval_s) or interval_s < 0:
        raise RequestError("field 'interval_s' must be a non-negative finite number")
    return {"run_id": run_id, "count": int(raw_count), "interval_s": interval_s}


def _validate_stream_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "run_id": _validate_identifier(payload, "run_id"),
        "block_id": _validate_identifier(payload, "block_id"),
        "case_id": _validate_identifier(payload, "case_id"),
        "window_id": _validate_identifier(payload, "window_id"),
        "topology": _validate_identifier(payload, "topology"),
        "rate": _validate_positive_rate(payload, "rate"),
    }


class _OrderedLogWriter:
    """Append JSONL records in sequence order (safe across worker threads)."""

    def __init__(self, path: Path) -> None:
        self._handle = path.open("a", encoding="utf-8", buffering=1)
        self._lock = threading.Lock()
        self._next_seq = 1
        self._pending: dict[int, dict[str, Any]] = {}
        self._closed = False

    def record(self, seq: int, payload: Mapping[str, Any]) -> None:
        with self._lock:
            if self._closed:
                return
            self._pending[int(seq)] = dict(payload)
            self._flush_ready_locked()

    def _flush_ready_locked(self) -> None:
        wrote = False
        while self._next_seq in self._pending:
            payload = self._pending.pop(self._next_seq)
            self._handle.write(json.dumps(payload, separators=(",", ":")) + "\n")
            self._next_seq += 1
            wrote = True
        if wrote:
            self._handle.flush()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            for seq in sorted(self._pending):
                payload = self._pending.pop(seq)
                self._handle.write(json.dumps(payload, separators=(",", ":")) + "\n")
            self._handle.flush()
            self._handle.close()
            self._closed = True


class ProbeGenerator:
    """State machine and emission engine behind the HTTP API."""

    def __init__(self, config: GeneratorConfig) -> None:
        self.config = config
        self._lock = threading.RLock()
        self._state = "idle"
        self._mode = ""
        self._done = True
        self._error: str | None = None
        self._run_id = ""
        self._window_id = ""
        self._stop_event: threading.Event | None = None
        self._controller: threading.Thread | None = None
        self._counts: dict[str, int] = {"emitted": 0, "skipped": 0, "failed": 0}

    # -- status ---------------------------------------------------------
    def status(self) -> dict[str, Any]:
        with self._lock:
            payload: dict[str, Any] = {
                "state": self._state,
                "mode": self._mode,
                "done": self._done,
                "run_id": self._run_id,
                "window_id": self._window_id,
                "counts": dict(self._counts),
                "node": self.config.node,
                "pod_ip": self.config.pod_ip,
            }
            if self._error:
                payload["error"] = self._error
            return payload

    def _increment(self, status: str) -> None:
        with self._lock:
            key = status if status in self._counts else "failed"
            self._counts[key] += 1

    def _reset_counts(self) -> None:
        with self._lock:
            self._counts = {"emitted": 0, "skipped": 0, "failed": 0}

    # -- controls -------------------------------------------------------
    def start(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise RequestError("request body must be a JSON object")
        mode = payload.get("mode")
        if mode not in ("stream", "validity"):
            raise RequestError("field 'mode' must be 'stream' or 'validity'")

        if mode == "stream":
            spec = _validate_stream_payload(payload)
            return self._start_stream(spec)
        spec = _validate_validity_payload(payload)
        return self._start_validity(spec)

    def _start_stream(self, spec: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if self._state not in _IDLE_STATES:
                raise RequestError(
                    f"generator is busy in state {self._state!r}", status=409, code="busy"
                )
            stop_event = threading.Event()
            self._stop_event = stop_event
            # Switch state before starting the controller thread / sending the response.
            self._state = "streaming"
            self._mode = "stream"
            self._done = False
            self._error = None
            self._run_id = str(spec["run_id"])
            self._window_id = str(spec["window_id"])
            self._reset_counts()
            controller = threading.Thread(
                target=self._run_stream,
                args=(spec, stop_event),
                name="probe-generator-stream",
                daemon=True,
            )
            self._controller = controller
            controller.start()
            return {
                "ok": True,
                "state": "streaming",
                "mode": "stream",
                "run_id": self._run_id,
                "window_id": self._window_id,
            }

    def _start_validity(self, spec: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if self._state not in _IDLE_STATES:
                raise RequestError(
                    f"generator is busy in state {self._state!r}", status=409, code="busy"
                )
            stop_event = threading.Event()
            self._stop_event = stop_event
            # Switch state before starting the controller thread / sending the response.
            self._state = "validity"
            self._mode = "validity"
            self._done = False
            self._error = None
            self._run_id = str(spec["run_id"])
            self._window_id = "validity"
            self._reset_counts()
            controller = threading.Thread(
                target=self._run_validity,
                args=(spec, stop_event),
                name="probe-generator-validity",
                daemon=True,
            )
            self._controller = controller
            controller.start()
            return {
                "ok": True,
                "state": "validity",
                "mode": "validity",
                "run_id": self._run_id,
                "window_id": "validity",
            }

    def stop(self) -> dict[str, Any]:
        with self._lock:
            event = self._stop_event
            if event is not None:
                event.set()
            if self._state in ("streaming", "validity"):
                self._state = "stopping"
                self._done = False
                response_state = "stopping"
            elif self._state == "stopping":
                response_state = "stopping"
            else:
                self._state = "idle"
                self._done = True
                response_state = "idle"
        return {"ok": True, "state": response_state}

    # -- records --------------------------------------------------------
    def _record(
        self,
        *,
        run_id: str,
        block_id: str,
        case_id: str,
        window_id: str,
        topology: str,
        seq: int,
        nonce: str,
        target_rate: float,
        scheduled_ns: int,
        emit_before_ns: int | None,
        emit_after_ns: int | None,
        status: str,
        reason: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "run_id": run_id,
            "block_id": block_id,
            "case_id": case_id,
            "window_id": window_id,
            "topology": topology,
            "seq": int(seq),
            "nonce": nonce,
            "target_rate": float(target_rate),
            "scheduled_ns": int(scheduled_ns),
            "emit_before_ns": emit_before_ns,
            "emit_after_ns": emit_after_ns,
            "node": self.config.node,
            "pod_ip": self.config.pod_ip,
            "status": status,
        }
        if reason is not None:
            payload["reason"] = reason
        return payload

    def _emit_once(
        self,
        *,
        run_id: str,
        block_id: str,
        case_id: str,
        window_id: str,
        topology: str,
        seq: int,
        nonce: str,
        target_rate: float,
        scheduled_ns: int,
    ) -> dict[str, Any]:
        emit_before_ns = time.time_ns()
        try:
            completed = subprocess.run(
                [self.config.resolved_python_bin(), "-c", "pass", nonce],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=self.config.spawn_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            emit_after_ns = time.time_ns()
            return self._record(
                run_id=run_id,
                block_id=block_id,
                case_id=case_id,
                window_id=window_id,
                topology=topology,
                seq=seq,
                nonce=nonce,
                target_rate=target_rate,
                scheduled_ns=scheduled_ns,
                emit_before_ns=emit_before_ns,
                emit_after_ns=emit_after_ns,
                status="failed",
                reason="spawn_timeout",
            )
        except OSError as exc:
            emit_after_ns = time.time_ns()
            return self._record(
                run_id=run_id,
                block_id=block_id,
                case_id=case_id,
                window_id=window_id,
                topology=topology,
                seq=seq,
                nonce=nonce,
                target_rate=target_rate,
                scheduled_ns=scheduled_ns,
                emit_before_ns=emit_before_ns,
                emit_after_ns=emit_after_ns,
                status="failed",
                reason=f"spawn_error: {exc}",
            )
        emit_after_ns = time.time_ns()
        if completed.returncode != 0:
            return self._record(
                run_id=run_id,
                block_id=block_id,
                case_id=case_id,
                window_id=window_id,
                topology=topology,
                seq=seq,
                nonce=nonce,
                target_rate=target_rate,
                scheduled_ns=scheduled_ns,
                emit_before_ns=emit_before_ns,
                emit_after_ns=emit_after_ns,
                status="failed",
                reason=f"exit_code_{completed.returncode}",
            )
        return self._record(
            run_id=run_id,
            block_id=block_id,
            case_id=case_id,
            window_id=window_id,
            topology=topology,
            seq=seq,
            nonce=nonce,
            target_rate=target_rate,
            scheduled_ns=scheduled_ns,
            emit_before_ns=emit_before_ns,
            emit_after_ns=emit_after_ns,
            status="emitted",
        )

    # -- stream mode ----------------------------------------------------
    def _run_stream(self, spec: dict[str, Any], stop_event: threading.Event) -> None:
        writer: _OrderedLogWriter | None = None
        workers: list[threading.Thread] = []
        task_queue: queue.Queue = queue.Queue(maxsize=self.config.queue_size)
        try:
            log_dir = Path(self.config.log_dir)
            log_dir.mkdir(parents=True, exist_ok=True)
            log_path = log_dir / f"stream-{spec['run_id']}-{spec['window_id']}.jsonl"
            writer = _OrderedLogWriter(log_path)

            def worker_main() -> None:
                while True:
                    item = task_queue.get()
                    if item is None:
                        task_queue.task_done()
                        return
                    seq, nonce, scheduled_ns, rate = item
                    try:
                        record = self._emit_once(
                            run_id=str(spec["run_id"]),
                            block_id=str(spec["block_id"]),
                            case_id=str(spec["case_id"]),
                            window_id=str(spec["window_id"]),
                            topology=str(spec["topology"]),
                            seq=int(seq),
                            nonce=str(nonce),
                            target_rate=float(rate),
                            scheduled_ns=int(scheduled_ns),
                        )
                    except Exception as exc:  # pragma: no cover - defensive
                        record = self._record(
                            run_id=str(spec["run_id"]),
                            block_id=str(spec["block_id"]),
                            case_id=str(spec["case_id"]),
                            window_id=str(spec["window_id"]),
                            topology=str(spec["topology"]),
                            seq=int(seq),
                            nonce=str(nonce),
                            target_rate=float(rate),
                            scheduled_ns=int(scheduled_ns),
                            emit_before_ns=None,
                            emit_after_ns=None,
                            status="failed",
                            reason=f"worker_error: {type(exc).__name__}: {exc}",
                        )
                    try:
                        writer.record(int(seq), record)
                        self._increment(str(record.get("status", "failed")))
                    finally:
                        task_queue.task_done()

            for index in range(self.config.max_workers):
                thread = threading.Thread(
                    target=worker_main, name=f"probe-generator-worker-{index}", daemon=True
                )
                thread.start()
                workers.append(thread)

            rate = float(spec["rate"])
            t0_mono_ns = time.monotonic_ns()
            t0_epoch_ns = time.time_ns()
            seq = 1
            while not stop_event.is_set():
                offset_ns = int(round((seq - 1) * 1_000_000_000.0 / rate))
                delay_s = (t0_mono_ns + offset_ns - time.monotonic_ns()) / 1_000_000_000.0
                if delay_s > 0 and stop_event.wait(delay_s):
                    break
                if stop_event.is_set():
                    break
                scheduled_ns = t0_epoch_ns + offset_ns
                nonce = f"evt-{spec['run_id']}-{spec['window_id']}-{seq}"
                item = (seq, nonce, scheduled_ns, rate)
                try:
                    task_queue.put_nowait(item)
                except queue.Full:
                    record = self._record(
                        run_id=str(spec["run_id"]),
                        block_id=str(spec["block_id"]),
                        case_id=str(spec["case_id"]),
                        window_id=str(spec["window_id"]),
                        topology=str(spec["topology"]),
                        seq=seq,
                        nonce=nonce,
                        target_rate=rate,
                        scheduled_ns=scheduled_ns,
                        emit_before_ns=None,
                        emit_after_ns=None,
                        status="skipped",
                        reason="queue_full",
                    )
                    writer.record(seq, record)
                    self._increment("skipped")
                seq += 1

            if stop_event.is_set():
                with self._lock:
                    if self._state == "streaming":
                        self._state = "stopping"

            task_queue.join()
            for _ in workers:
                task_queue.put(None)
            for thread in workers:
                thread.join()
            writer.close()
            writer = None
            with self._lock:
                self._done = True
                if self._state == "stopping" or stop_event.is_set():
                    self._state = "idle"
                else:
                    self._state = "done"
        except Exception as exc:  # pragma: no cover - defensive
            with self._lock:
                self._error = f"{type(exc).__name__}: {exc}"
                self._done = True
                self._state = "done"
        finally:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass
            for thread in workers:
                if thread.is_alive():
                    try:
                        task_queue.put_nowait(None)
                    except queue.Full:
                        pass

    # -- validity mode --------------------------------------------------
    def _run_validity(self, spec: dict[str, Any], stop_event: threading.Event) -> None:
        writer: _OrderedLogWriter | None = None
        try:
            log_dir = Path(self.config.log_dir)
            log_dir.mkdir(parents=True, exist_ok=True)
            log_path = log_dir / f"validity-{spec['run_id']}.jsonl"
            writer = _OrderedLogWriter(log_path)
            run_id = str(spec["run_id"])
            count = int(spec["count"])
            interval_s = float(spec["interval_s"])
            target_rate = 0.0 if interval_s <= 0 else 1.0 / interval_s
            t0_mono_ns = time.monotonic_ns()
            t0_epoch_ns = time.time_ns()
            for seq in range(1, count + 1):
                if stop_event.is_set():
                    break
                offset_ns = int(round((seq - 1) * interval_s * 1_000_000_000.0))
                delay_s = (t0_mono_ns + offset_ns - time.monotonic_ns()) / 1_000_000_000.0
                if delay_s > 0 and stop_event.wait(delay_s):
                    break
                if stop_event.is_set():
                    break
                nonce = f"valid-{run_id}-{seq}"
                record = self._emit_once(
                    run_id=run_id,
                    block_id="",
                    case_id="",
                    window_id="validity",
                    topology="validity",
                    seq=seq,
                    nonce=nonce,
                    target_rate=target_rate,
                    scheduled_ns=t0_epoch_ns + offset_ns,
                )
                writer.record(seq, record)
                self._increment(str(record.get("status", "failed")))
            writer.close()
            writer = None
            with self._lock:
                self._done = True
                if stop_event.is_set():
                    self._state = "idle"
                else:
                    self._state = "done"
        except Exception as exc:  # pragma: no cover - defensive
            with self._lock:
                self._error = f"{type(exc).__name__}: {exc}"
                self._done = True
                self._state = "done"
        finally:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass


class ProbeGeneratorHandler(BaseHTTPRequestHandler):
    server_version = "ProbeGenerator/1.0"
    protocol_version = "HTTP/1.1"
    generator: ProbeGenerator

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Keep stdout/stderr clean; container logs are not benchmark evidence.
        return

    def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
        body = json.dumps(dict(payload)).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except (TypeError, ValueError):
            raise RequestError("invalid Content-Length header")
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise RequestError("request body is too large")
        raw = self.rfile.read(length) if length else b""
        if not raw.strip():
            return {}
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RequestError(f"invalid JSON body: {exc}") from exc
        if not isinstance(payload, dict):
            raise RequestError("request body must be a JSON object")
        return payload

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        path = urlsplit(self.path).path
        if path == "/healthz":
            state = self.generator.status().get("state", "idle")
            self._send_json(200, {"ok": True, "status": "ok", "state": state})
            return
        if path == "/status":
            payload = {"ok": True}
            payload.update(self.generator.status())
            self._send_json(200, payload)
            return
        self._send_json(404, {"ok": False, "status": "not_found", "error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        path = urlsplit(self.path).path
        if path == "/run":
            try:
                payload = self._read_json()
                result = self.generator.start(payload)
            except RequestError as exc:
                self._send_json(
                    exc.status,
                    {"ok": False, "status": exc.code, "error": str(exc)},
                )
                return
            except Exception as exc:  # pragma: no cover - defensive
                self._send_json(
                    500,
                    {"ok": False, "status": "error", "error": f"{type(exc).__name__}: {exc}"},
                )
                return
            self._send_json(200, result)
            return
        if path == "/stop":
            try:
                self._read_json()
            except RequestError:
                pass
            try:
                result = self.generator.stop()
            except Exception as exc:  # pragma: no cover - defensive
                self._send_json(
                    500,
                    {"ok": False, "status": "error", "error": f"{type(exc).__name__}: {exc}"},
                )
                return
            self._send_json(200, result)
            return
        self._send_json(404, {"ok": False, "status": "not_found", "error": "not found"})


class GeneratorHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    generator: ProbeGenerator


def create_server(config: GeneratorConfig | None = None) -> GeneratorHTTPServer:
    cfg = config or GeneratorConfig.from_env()
    generator = ProbeGenerator(cfg)
    handler = type(
        "BoundProbeGeneratorHandler",
        (ProbeGeneratorHandler,),
        {"generator": generator},
    )
    server = GeneratorHTTPServer((cfg.host, cfg.port), handler)
    server.generator = generator
    return server


def main() -> int:
    server = create_server()
    host, port = server.server_address[:2]
    print(f"probe-generator listening on {host}:{port}", flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            server.generator.stop()
        finally:
            server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
