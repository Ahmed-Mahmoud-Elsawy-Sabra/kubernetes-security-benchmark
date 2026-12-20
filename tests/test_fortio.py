"""Tests for the Fortio JSON parser."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bench.fortio import FortioParseError, parse_fortio, parse_fortio_file


def _document(**overrides):
    doc = {
        "URL": "http://web-w2.tenant-a.svc.cluster.local/",
        "Labels": "inter-window",
        "RequestedQPS": "100",
        "RequestedDuration": "120s",
        "ActualQPS": 99.5,
        "ActualDuration": 120.1,
        "DurationHistogram": {
            "Count": 12000,
            "Min": 0.001,
            "Max": 0.05,
            "Percentiles": [
                {"Percentage": 50, "Value": 0.002},
                {"Percentage": 95, "Value": 0.008},
                {"Percentage": 99, "Value": 0.012},
            ],
            "Data": [],
        },
        "StatusCodes": {"200": 11940, "503": 60},
        "ConnectionErrors": 2,
    }
    doc.update(overrides)
    return doc


class FortioTests(unittest.TestCase):
    def test_parses_percentiles_in_ms(self) -> None:
        summary = parse_fortio(_document())
        self.assertAlmostEqual(summary.p50_ms, 2.0)
        self.assertAlmostEqual(summary.p95_ms, 8.0)
        self.assertAlmostEqual(summary.p99_ms, 12.0)
        self.assertAlmostEqual(summary.actual_qps, 99.5)
        self.assertAlmostEqual(summary.requested_qps, 100.0)
        self.assertEqual(summary.total_requests, 12000)
        self.assertEqual(summary.ok_requests, 11940)
        self.assertAlmostEqual(summary.error_pct, 0.5)
        self.assertEqual(summary.connection_errors, 2)
        self.assertAlmostEqual(summary.min_ms, 1.0)
        self.assertAlmostEqual(summary.max_ms, 50.0)

    def test_fallback_to_buckets_when_percentiles_missing(self) -> None:
        doc = _document()
        doc["DurationHistogram"] = {
            "Count": 1000,
            "Percentiles": [],
            "Data": [
                {"Start": 0.0, "End": 0.005, "Percent": 0, "Count": 950},
                {"Start": 0.005, "End": 0.020, "Percent": 95, "Count": 50},
            ],
        }
        summary = parse_fortio(doc)
        self.assertAlmostEqual(summary.p50_ms, 5.0)
        self.assertAlmostEqual(summary.p95_ms, 5.0)
        self.assertAlmostEqual(summary.p99_ms, 20.0)

    def test_error_pct_counts_only_2xx_3xx_as_ok(self) -> None:
        doc = _document(StatusCodes={"200": 11520, "302": 400, "500": 80})
        summary = parse_fortio(doc)
        self.assertEqual(summary.ok_requests, 11920)
        self.assertAlmostEqual(summary.error_pct, 100.0 * 80 / 12000)

    def test_missing_histogram_raises(self) -> None:
        with self.assertRaises(FortioParseError):
            parse_fortio({"URL": "x"})
        with self.assertRaises(FortioParseError):
            parse_fortio({"DurationHistogram": {"Count": 0, "Percentiles": []}})

    def test_parse_from_file_and_json_string(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fortio.json"
            path.write_text(json.dumps(_document()), encoding="utf-8")
            from_file = parse_fortio_file(path)
            from_string = parse_fortio(json.dumps(_document()))
        self.assertEqual(from_file.p95_ms, from_string.p95_ms)
        self.assertEqual(from_file.to_dict()["p95_ms"], from_string.p95_ms)


if __name__ == "__main__":
    unittest.main()
