"""Generator emission log, Falco/Tetragon JSON parsing, and matching.

Implements protocol §§6.4, 11.3:

* generator emissions are JSONL records written by the probe generator;
* Falco records are the JSON lines emitted by Falco with ``json_output``;
* Tetragon records are the JSON lines of ``process_exec`` events;
* a detection matches when its rule/policy belongs to the research scope and
  its payload carries a generator nonce;
* latency (ms) = (tool event timestamp - generator emit_before) / 1e6;
* event loss (%) = 100 * (1 - unique matched nonces / emitted nonces);
* false positives = in-window in-scope records that match no injected nonce.

The exact field mapping is frozen with this parser in pre-registration v1.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .stats import percentile

NONCE_RE = re.compile(r"(?:evt|valid)-[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]")
TIMESTAMP_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$"
)

DEFAULT_FALCO_RULE = "Research Python Runtime Probe"
DEFAULT_TETRAGON_POLICY = "research-python-exec-observe"
DEFAULT_SCOPE_BINARY = "/usr/local/bin/python"


class ParseError(ValueError):
    """Raised for malformed evidence records."""


# --------------------------------------------------------------------------
# timestamps and nonces
# --------------------------------------------------------------------------
def parse_timestamp_ns(value: Any) -> int:
    """Parse RFC3339 (nanosecond precision) or integer-epoch-nanoseconds to int ns."""
    if isinstance(value, bool):
        raise ParseError(f"invalid timestamp: {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if not isinstance(value, str):
        raise ParseError(f"invalid timestamp: {value!r}")
    text = value.strip()
    if re.fullmatch(r"\d+", text):
        return int(text)
    match = TIMESTAMP_RE.match(text)
    if not match:
        raise ParseError(f"unrecognized timestamp: {value!r}")
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    import datetime as _dt

    if zone is None or zone == "Z":
        tz = _dt.timezone.utc
    else:
        sign = 1 if zone[0] == "+" else -1
        digits = zone[1:].replace(":", "")
        tz = _dt.timezone(sign * _dt.timedelta(hours=int(digits[:2]), minutes=int(digits[2:4])))
    base = _dt.datetime(
        int(year), int(month), int(day), int(hour), int(minute), int(second), tzinfo=tz
    )
    epoch = int(base.timestamp())
    nanos = 0
    if fraction:
        nanos = int((fraction + "000000000")[:9])
    return epoch * 1_000_000_000 + nanos


def extract_nonces(*texts: Any) -> list[str]:
    """Return unique nonces found in any of the supplied strings, in order."""
    found: list[str] = []
    seen: set[str] = set()
    for text in texts:
        if not isinstance(text, str):
            continue
        for match in NONCE_RE.finditer(text):
            nonce = match.group(0)
            if nonce not in seen:
                seen.add(nonce)
                found.append(nonce)
    return found


# --------------------------------------------------------------------------
# generator emission log
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Emission:
    run_id: str
    case_id: str
    window_id: str
    seq: int
    nonce: str
    target_rate: float
    scheduled_ns: int
    emit_before_ns: int | None
    emit_after_ns: int | None
    status: str
    block_id: str = ""
    topology: str = ""
    node: str = ""
    pod_ip: str = ""


def parse_emission_line(line: str) -> Emission:
    record = json.loads(line)
    if not isinstance(record, Mapping):
        raise ParseError("generator record must be a JSON object")
    try:
        return Emission(
            run_id=str(record["run_id"]),
            case_id=str(record["case_id"]),
            window_id=str(record["window_id"]),
            seq=int(record["seq"]),
            nonce=str(record["nonce"]),
            target_rate=float(record.get("target_rate", 0.0)),
            scheduled_ns=int(record.get("scheduled_ns", 0)),
            emit_before_ns=None if record.get("emit_before_ns") is None else int(record["emit_before_ns"]),
            emit_after_ns=None if record.get("emit_after_ns") is None else int(record["emit_after_ns"]),
            status=str(record.get("status", "emitted")),
            block_id=str(record.get("block_id", "")),
            topology=str(record.get("topology", "")),
            node=str(record.get("node", "")),
            pod_ip=str(record.get("pod_ip", "")),
        )
    except KeyError as exc:
        raise ParseError(f"generator record missing field {exc}") from exc


def load_emissions(path: str | Path) -> list[Emission]:
    emissions: list[Emission] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line in handle:
            text = line.strip()
            if text:
                emissions.append(parse_emission_line(text))
    return emissions


# --------------------------------------------------------------------------
# tool records (normalized)
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class DetectionRecord:
    tool: str
    timestamp_ns: int
    rule_or_policy: str
    nonce: str | None
    in_scope: bool
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)


def parse_falco_line(line: str, *, scope_rule: str = DEFAULT_FALCO_RULE) -> DetectionRecord | None:
    text = line.strip()
    if not text:
        return None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None  # Falco startup banners and non-JSON lines are ignored
    if not isinstance(payload, Mapping):
        return None
    rule = str(payload.get("rule", ""))
    raw_time = payload.get("time")
    if raw_time is None:
        raw_time = (payload.get("output_fields") or {}).get("evt.time")
    if raw_time is None:
        return None
    timestamp_ns = parse_timestamp_ns(raw_time)
    output_fields = payload.get("output_fields") or {}
    candidates = [payload.get("output"), output_fields.get("proc.cmdline"), output_fields.get("proc.args"), output_fields.get("container.name")]
    nonces = extract_nonces(*candidates)
    return DetectionRecord(
        tool="falco",
        timestamp_ns=timestamp_ns,
        rule_or_policy=rule,
        nonce=nonces[0] if nonces else None,
        in_scope=(rule == scope_rule),
        raw={k: payload.get(k) for k in ("rule", "priority", "time", "output", "hostname")},
    )


def _tetragon_process(record: Mapping[str, Any]) -> Mapping[str, Any] | None:
    for key in ("process_exec", "process_kprobe"):
        section = record.get(key)
        if isinstance(section, Mapping):
            process = section.get("process")
            if isinstance(process, Mapping):
                return process
    return None


def parse_tetragon_line(
    line: str,
    *,
    scope_binary: str = DEFAULT_SCOPE_BINARY,
    policy_name: str = DEFAULT_TETRAGON_POLICY,
) -> DetectionRecord | None:
    text = line.strip()
    if not text:
        return None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, Mapping):
        return None
    process = _tetragon_process(payload)
    if process is None:
        return None
    section = payload.get("process_exec") or payload.get("process_kprobe") or {}
    raw_time = section.get("time") or process.get("start_time")
    if raw_time is None:
        return None
    timestamp_ns = parse_timestamp_ns(raw_time)
    binary = str(process.get("binary", ""))
    arguments = process.get("arguments")
    if isinstance(arguments, str):
        arg_text = arguments
    elif isinstance(arguments, Sequence):
        arg_text = " ".join(str(a) for a in arguments)
    else:
        arg_text = ""
    nonces = extract_nonces(arg_text)
    in_scope = binary == scope_binary
    return DetectionRecord(
        tool="tetragon",
        timestamp_ns=timestamp_ns,
        rule_or_policy=policy_name if in_scope else "out-of-scope",
        nonce=nonces[0] if nonces else None,
        in_scope=in_scope,
        raw={"binary": binary, "arguments": arg_text[:200], "time": raw_time},
    )


def load_tool_records(
    path: str | Path,
    *,
    tool: str,
    scope_rule: str = DEFAULT_FALCO_RULE,
    scope_binary: str = DEFAULT_SCOPE_BINARY,
) -> list[DetectionRecord]:
    if tool not in ("falco", "tetragon"):
        raise ParseError(f"unknown tool: {tool!r}")
    records: list[DetectionRecord] = []
    with Path(path).open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if tool == "falco":
                record = parse_falco_line(line, scope_rule=scope_rule)
            else:
                record = parse_tetragon_line(line, scope_binary=scope_binary)
            if record is not None:
                records.append(record)
    return records


# --------------------------------------------------------------------------
# window matching
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class WindowDetectionSummary:
    emitted: int
    matched_unique: int
    loss_pct: float
    latency_p50_ms: float | None
    latency_p95_ms: float | None
    fp_count: int
    fp_rate_per_1000: float
    fp_rate_per_10min: float
    duplicate_matches: int
    skipped_emissions: int

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def summarize_window_detections(
    emissions: Sequence[Emission],
    records: Sequence[DetectionRecord],
    *,
    window_id: str,
    window_start_ns: int,
    window_end_ns: int,
    emitted_status: str = "emitted",
) -> WindowDetectionSummary:
    """Match generator ground truth against tool records for one window."""
    ground = [e for e in emissions if e.window_id == window_id and e.status == emitted_status and e.emit_before_ns is not None]
    skipped = sum(1 for e in emissions if e.window_id == window_id and e.status != emitted_status)
    by_nonce = {e.nonce: e for e in ground}

    in_window = [r for r in records if window_start_ns <= r.timestamp_ns <= window_end_ns and r.in_scope]
    matched_nonces: set[str] = set()
    latencies: list[float] = []
    first_record_for_nonce: dict[str, DetectionRecord] = {}
    for record in in_window:
        if record.nonce is None or record.nonce not in by_nonce:
            continue
        if record.nonce not in first_record_for_nonce or record.timestamp_ns < first_record_for_nonce[record.nonce].timestamp_ns:
            first_record_for_nonce[record.nonce] = record
    for nonce, record in first_record_for_nonce.items():
        matched_nonces.add(nonce)
        emission = by_nonce[nonce]
        latencies.append((record.timestamp_ns - int(emission.emit_before_ns)) / 1_000_000.0)

    matched_records = sum(1 for r in in_window if r.nonce is not None and r.nonce in by_nonce)
    duplicates = max(0, matched_records - len(matched_nonces))
    fp_records = [r for r in in_window if r.nonce is None or r.nonce not in by_nonce]
    fp_count = len(fp_records)

    emitted = len(ground)
    matched = len(matched_nonces)
    loss_pct = 0.0 if emitted == 0 else 100.0 * (1.0 - matched / emitted)
    duration_s = max((window_end_ns - window_start_ns) / 1_000_000_000.0, 1e-9)
    fp_per_1000 = 0.0 if emitted == 0 else 1000.0 * fp_count / emitted
    fp_per_10min = fp_count * 600.0 / duration_s

    return WindowDetectionSummary(
        emitted=emitted,
        matched_unique=matched,
        loss_pct=loss_pct,
        latency_p50_ms=percentile(latencies, 50.0) if latencies else None,
        latency_p95_ms=percentile(latencies, 95.0) if latencies else None,
        fp_count=fp_count,
        fp_rate_per_1000=fp_per_1000,
        fp_rate_per_10min=fp_per_10min,
        duplicate_matches=duplicates,
        skipped_emissions=skipped,
    )
