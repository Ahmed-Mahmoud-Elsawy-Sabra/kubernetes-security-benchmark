"""Tests for generator emission parsing, tool parsing, and window matching."""

from __future__ import annotations

import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

from bench.detections import (
    DEFAULT_FALCO_RULE,
    DEFAULT_TETRAGON_POLICY,
    Emission,
    ParseError,
    extract_nonces,
    load_emissions,
    load_tool_records,
    parse_falco_line,
    parse_tetragon_line,
    parse_timestamp_ns,
    summarize_window_detections,
)


class TimestampAndNonceTests(unittest.TestCase):
    def test_parse_rfc3339_nanoseconds(self) -> None:
        text = "2026-12-20T11:00:00.123456789Z"
        expected = int(dt.datetime(2026, 12, 20, 11, 0, 0, tzinfo=dt.timezone.utc).timestamp()) * 10**9 + 123456789
        self.assertEqual(parse_timestamp_ns(text), expected)

    def test_parse_integer_and_offset(self) -> None:
        self.assertEqual(parse_timestamp_ns(123456789), 123456789)
        self.assertEqual(parse_timestamp_ns("123456789"), 123456789)
        self.assertEqual(
            parse_timestamp_ns("2026-12-20T13:00:00+02:00"),
            int(dt.datetime(2026, 12, 20, 11, 0, 0, tzinfo=dt.timezone.utc).timestamp()) * 10**9,
        )

    def test_invalid_timestamp_raises(self) -> None:
        with self.assertRaises(ParseError):
            parse_timestamp_ns("yesterday")

    def test_extract_nonces(self) -> None:
        text = "python -c pass evt-b001-r03-np-falco-inter-17 and valid-b001-r03-4 duplicate evt-b001-r03-np-falco-inter-17"
        self.assertEqual(extract_nonces(text), ["evt-b001-r03-np-falco-inter-17", "valid-b001-r03-4"])


class ToolParsingTests(unittest.TestCase):
    def test_falco_json_line(self) -> None:
        payload = {
            "rule": DEFAULT_FALCO_RULE,
            "priority": "Notice",
            "time": "2026-12-20T11:00:01.500000000Z",
            "output": "Research runtime probe detected (evt-b001-r01-np-falco-inter-7)",
            "output_fields": {"proc.cmdline": "/usr/local/bin/python -c pass evt-b001-r01-np-falco-inter-7"},
        }
        record = parse_falco_line(json.dumps(payload))
        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.tool, "falco")
        self.assertEqual(record.rule_or_policy, DEFAULT_FALCO_RULE)
        self.assertEqual(record.nonce, "evt-b001-r01-np-falco-inter-7")
        self.assertTrue(record.in_scope)
        self.assertEqual(record.timestamp_ns, parse_timestamp_ns(payload["time"]))

    def test_falco_non_json_and_out_of_scope(self) -> None:
        self.assertIsNone(parse_falco_line("* Falco initialized"))
        payload = {"rule": "Terminal shell in container", "time": "2026-12-20T11:00:01Z", "output": "x"}
        record = parse_falco_line(json.dumps(payload))
        assert record is not None
        self.assertFalse(record.in_scope)
        self.assertIsNone(record.nonce)

    def test_tetragon_process_exec_line(self) -> None:
        payload = {
            "process_exec": {
                "process": {
                    "binary": "/usr/local/bin/python",
                    "arguments": "-c pass evt-b001-r02-np-tetragon-inter-9",
                },
                "time": "2026-12-20T11:00:02.250000000Z",
            }
        }
        record = parse_tetragon_line(json.dumps(payload))
        assert record is not None
        self.assertEqual(record.tool, "tetragon")
        self.assertEqual(record.rule_or_policy, DEFAULT_TETRAGON_POLICY)
        self.assertEqual(record.nonce, "evt-b001-r02-np-tetragon-inter-9")
        self.assertTrue(record.in_scope)

    def test_tetragon_out_of_scope_binary(self) -> None:
        payload = {
            "process_exec": {
                "process": {"binary": "/bin/sh", "arguments": "-c echo evt-x-1"},
                "time": "2026-12-20T11:00:02Z",
            }
        }
        record = parse_tetragon_line(json.dumps(payload))
        assert record is not None
        self.assertFalse(record.in_scope)
        self.assertEqual(record.rule_or_policy, "out-of-scope")


class WindowMatchingTests(unittest.TestCase):
    def _emission(self, seq: int, nonce: str, before: int) -> Emission:
        return Emission(
            run_id="b001-r01-falco",
            case_id="falco",
            window_id="inter",
            seq=seq,
            nonce=nonce,
            target_rate=10.0,
            scheduled_ns=before,
            emit_before_ns=before,
            emit_after_ns=before + 1_000_000,
            status="emitted",
        )

    def test_loss_latency_and_false_positives(self) -> None:
        t0 = 1_000_000_000_000
        emissions = [
            self._emission(0, "evt-b001-r01-falco-inter-0", t0 + 100_000_000),
            self._emission(1, "evt-b001-r01-falco-inter-1", t0 + 200_000_000),
            self._emission(2, "evt-b001-r01-falco-inter-2", t0 + 300_000_000),
        ]
        emissions.append(
            Emission("b001-r01-falco", "falco", "inter", 3, "evt-b001-r01-falco-inter-3", 10.0, t0, None, None, "skipped")
        )
        falco_lines = [
            json.dumps({"rule": DEFAULT_FALCO_RULE, "time": t0 + 110_000_000, "output": "evt-b001-r01-falco-inter-0"}),
            json.dumps({"rule": DEFAULT_FALCO_RULE, "time": t0 + 203_000_000, "output": "evt-b001-r01-falco-inter-1"}),
            json.dumps({"rule": DEFAULT_FALCO_RULE, "time": t0 + 204_000_000, "output": "evt-b001-r01-falco-inter-1"}),  # duplicate
            json.dumps({"rule": DEFAULT_FALCO_RULE, "time": t0 + 250_000_000, "output": "no nonce here"}),  # false positive
            json.dumps({"rule": "Other rule", "time": t0 + 260_000_000, "output": "evt-b001-r01-falco-inter-2"}),  # out of scope
            json.dumps({"rule": DEFAULT_FALCO_RULE, "time": t0 + 900_000_000_000, "output": "evt-b001-r01-falco-inter-2"}),  # after window
        ]
        records = [r for r in (parse_falco_line(line) for line in falco_lines) if r is not None]
        summary = summarize_window_detections(
            emissions,
            records,
            window_id="inter",
            window_start_ns=t0,
            window_end_ns=t0 + 10_000_000_000,
        )
        self.assertEqual(summary.emitted, 3)
        self.assertEqual(summary.matched_unique, 2)
        self.assertAlmostEqual(summary.loss_pct, 100.0 * (1 - 2 / 3))
        self.assertEqual(summary.fp_count, 1)
        self.assertAlmostEqual(summary.fp_rate_per_1000, 1000.0 / 3.0)
        self.assertAlmostEqual(summary.fp_rate_per_10min, 60.0)
        self.assertEqual(summary.duplicate_matches, 1)
        self.assertEqual(summary.skipped_emissions, 1)
        # Latencies: nonce-0 → 10 ms, nonce-1 → 3 ms (first record only).
        # nonce-2 has no in-window in-scope record (out-of-scope and after-window are excluded).
        self.assertIsNotNone(summary.latency_p50_ms)
        assert summary.latency_p50_ms is not None
        assert summary.latency_p95_ms is not None
        self.assertAlmostEqual(summary.latency_p50_ms, 6.5, places=6)
        self.assertAlmostEqual(summary.latency_p95_ms, 3.0 + 0.95 * (10.0 - 3.0), places=6)

    def test_loaders_read_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            emission_path = folder / "generator.jsonl"
            emission_path.write_text(
                json.dumps(
                    {
                        "run_id": "b001-r01-base",
                        "case_id": "base",
                        "window_id": "intra",
                        "seq": 0,
                        "nonce": "evt-b001-r01-base-intra-0",
                        "target_rate": 10,
                        "scheduled_ns": 1,
                        "emit_before_ns": 2,
                        "emit_after_ns": 3,
                        "status": "emitted",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertEqual(len(load_emissions(emission_path)), 1)
            tool_path = folder / "tetragon.jsonl"
            tool_path.write_text(
                json.dumps(
                    {
                        "process_exec": {
                            "process": {"binary": "/usr/local/bin/python", "arguments": "-c pass valid-b001-r01-1"},
                            "time": "2026-12-20T11:00:00Z",
                        }
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            records = load_tool_records(tool_path, tool="tetragon")
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0].nonce, "valid-b001-r01-1")


if __name__ == "__main__":
    unittest.main()
