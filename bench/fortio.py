"""Fortio JSON parser for the P1 HTTP windows (protocol §11.1).

Fortio writes ``DurationHistogram`` values in seconds; this parser converts
them to milliseconds. The conversion, the percentile field mapping, and the
error-rate definition are the ones to be frozen in pre-registration v1;
until then this module is the single implementation used by analysis.

Error rate definition used here (documented, matches protocol §4.1 "HTTP
error percentage is an outcome")::

    total_requests = DurationHistogram.Count
    ok_requests    = sum(StatusCodes[code] for 200 <= code < 400)
    error_pct      = 100 * (total_requests - ok_requests) / total_requests
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping

SECONDS_TO_MS = 1000.0


class FortioParseError(ValueError):
    """Raised when a Fortio JSON document lacks the required fields."""


@dataclass(frozen=True)
class FortioSummary:
    url: str
    labels: str
    requested_qps: float | None
    actual_qps: float
    actual_duration_s: float
    total_requests: int
    ok_requests: int
    error_pct: float
    connection_errors: int
    p50_ms: float
    p95_ms: float
    p99_ms: float
    min_ms: float | None
    max_ms: float | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _to_float(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        return None


def _percentiles_from_list(percentiles: list[Mapping[str, Any]]) -> dict[float, float]:
    table: dict[float, float] = {}
    for entry in percentiles:
        percentage = _to_float(entry.get("Percentage"))
        value = _to_float(entry.get("Value"))
        if percentage is not None and value is not None:
            table[percentage] = value
    return table


def _percentile_from_buckets(buckets: list[Mapping[str, Any]], target_pct: float) -> float | None:
    """Fallback percentile from Fortio histogram buckets (values in seconds)."""
    counts: list[tuple[float, int]] = []
    for bucket in buckets:
        end = _to_float(bucket.get("End"))
        count = bucket.get("Count")
        if end is None or count is None:
            continue
        counts.append((end, int(count)))
    total = sum(count for _, count in counts)
    if total <= 0:
        return None
    threshold = total * target_pct / 100.0
    cumulative = 0
    for end, count in counts:
        cumulative += count
        if cumulative >= threshold:
            return end
    return counts[-1][0]


def parse_fortio(document: Mapping[str, Any] | str | Path) -> FortioSummary:
    """Parse a Fortio JSON result (mapping, path, or JSON string)."""
    if isinstance(document, (str, Path)):
        path = Path(document)
        if path.exists():
            with path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
        else:
            payload = json.loads(str(document))
    else:
        payload = dict(document)

    if not isinstance(payload, Mapping):
        raise FortioParseError("Fortio document must be a JSON object")

    histogram = payload.get("DurationHistogram")
    if not isinstance(histogram, Mapping):
        raise FortioParseError("missing DurationHistogram object")

    total_requests = int(histogram.get("Count") or 0)
    if total_requests <= 0:
        raise FortioParseError("DurationHistogram.Count must be > 0")

    table = _percentiles_from_list(list(histogram.get("Percentiles") or []))
    buckets = list(histogram.get("Data") or [])
    values_ms: dict[str, float] = {}
    for label, pct in (("p50_ms", 50.0), ("p95_ms", 95.0), ("p99_ms", 99.0)):
        raw_seconds = table.get(pct)
        if raw_seconds is None:
            raw_seconds = _percentile_from_buckets(buckets, pct)
        if raw_seconds is None:
            raise FortioParseError(f"cannot determine percentile {pct:g} from histogram")
        values_ms[label] = float(raw_seconds) * SECONDS_TO_MS

    status_codes = payload.get("StatusCodes") or {}
    ok_requests = 0
    for code, count in status_codes.items():
        try:
            numeric = int(code)
        except (TypeError, ValueError):
            continue
        if 200 <= numeric < 400:
            ok_requests += int(count)
    error_pct = 100.0 * (total_requests - ok_requests) / total_requests

    connection_errors = payload.get("ConnectionErrors")
    if connection_errors is None:
        connection_errors = 0

    min_seconds = _to_float(histogram.get("Min"))
    max_seconds = _to_float(histogram.get("Max"))

    return FortioSummary(
        url=str(payload.get("URL") or ""),
        labels=str(payload.get("Labels") or ""),
        requested_qps=_to_float(payload.get("RequestedQPS")),
        actual_qps=float(_to_float(payload.get("ActualQPS")) or 0.0),
        actual_duration_s=float(_to_float(payload.get("ActualDuration")) or 0.0),
        total_requests=total_requests,
        ok_requests=ok_requests,
        error_pct=error_pct,
        connection_errors=int(connection_errors),
        p50_ms=values_ms["p50_ms"],
        p95_ms=values_ms["p95_ms"],
        p99_ms=values_ms["p99_ms"],
        min_ms=None if min_seconds is None else min_seconds * SECONDS_TO_MS,
        max_ms=None if max_seconds is None else max_seconds * SECONDS_TO_MS,
    )


def parse_fortio_file(path: str | Path) -> FortioSummary:
    return parse_fortio(Path(path))
